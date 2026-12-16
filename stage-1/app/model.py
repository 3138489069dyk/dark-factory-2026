"""The fleet: what the service knows, the rules of spec §1-§11, and the journal that makes
every answer survive a kill.

Every state change is one `command`: a small JSON object that this module applies. A live
request journals its command (and the response it is about to send) before answering, and
replay after a restart applies the very same commands through the very same code, so a
restarted service is the one that answered before it died.
"""
from __future__ import annotations

import json
import os
import threading

from .versions import fix_by, inside, version

COMPACT_BYTES = 8 * 1024 * 1024      # journal size that triggers a snapshot
SNAPSHOT = "state.json"
JOURNAL = "journal.log"


def _deployment(row: dict) -> dict:
    """A deployment's record, before any scan (§4, §8)."""
    return {"deployment_id": row["deployment_id"], "team_id": row["team_id"],
            "criticality": row["criticality"], "windows": list(row["windows"]),
            "packages": {}, "last_scan_day": None,
            "history": [[0, row["criticality"], list(row["windows"])]]}


class Fleet:
    """All state, and the rules that change it."""

    def __init__(self):
        self.highest_day = 0                     # §3
        self.teams: dict[str, str] = {}          # team id -> its current token
        self.roles = {"feed": "", "scanner": "", "ops": ""}
        self.tokens: dict[str, list] = {}        # token -> the caller that holds it
        self.issued: set[str] = set()            # every token any caller has held (§5)
        self.deployments: dict[str, dict] = {}
        self.releases: dict[str, list[str]] = {}  # package -> released versions, ascending
        self.advisories: dict[str, dict] = {}
        self.plans: dict[str, dict] = {}         # str(day) -> plan
        self.exposures: list[dict] = []          # every exposure, closed ones included
        self.idem: dict[str, dict] = {}          # caller -> key -> completed response (§12)

    # ---- reading -------------------------------------------------------------------

    def caller(self, token: str) -> list | None:
        """The caller holding `token`, or None when the token is unknown (§5)."""
        return self.tokens.get(token)

    def open_exposures(self) -> list[dict]:
        """Every exposure that still holds, unordered."""
        return [one for one in self.exposures if one["closed_day"] is None]

    def weight(self, exposure: dict, day: int) -> int:
        """The exposure's weight on `day` (§11)."""
        advisory = self.advisories[exposure["advisory_id"]]
        deployment = self.deployments[exposure["deployment_id"]]
        exploited = advisory["exploited_day"]
        return (deployment["criticality"] * advisory["severity"]
                * (10 if exploited is not None and exploited <= day else 1)
                * (5 if day > exposure["fix_by"] else 1))

    def closing_version(self, package: str, running: str, ranges: list[dict]) -> str | None:
        """The oldest released version of `package` newer than `running` that lies outside
        every one of `ranges`, or None (§14)."""
        for candidate in self.releases.get(package, ()):
            if version(candidate) > version(running) and not inside(candidate, ranges):
                return candidate
        return None

    def plan_for(self, day: int, slots: int) -> list[dict]:
        """The upgrades of the plan for `day`, following the policy of §14: the open
        exposures that a released upgrade would close, heaviest first, then the lower
        deployment id and the lower advisory id; one upgrade per deployment and package."""
        ranked = []
        for exposure in self.open_exposures():
            deployment = self.deployments[exposure["deployment_id"]]
            if day % 7 not in deployment["windows"]:
                continue
            advisory = self.advisories[exposure["advisory_id"]]
            running = deployment["packages"].get(advisory["package"])
            if running is None:
                continue
            target = self.closing_version(advisory["package"], running, advisory["ranges"])
            if target is None:
                continue
            ranked.append((self.weight(exposure, day), exposure["deployment_id"],
                           exposure["advisory_id"], advisory["package"], target))
        ranked.sort(key=lambda one: (-one[0], one[1], one[2]))
        upgrades: list[dict] = []
        done: set[tuple[str, str]] = set()
        for _, deployment_id, _, package, target in ranked:
            if len(upgrades) >= slots:
                break
            if (deployment_id, package) in done:
                continue
            done.add((deployment_id, package))
            upgrades.append({"deployment_id": deployment_id, "package": package,
                             "version": target})
        return upgrades

    # ---- writing -------------------------------------------------------------------

    def apply(self, command: dict) -> None:
        """Apply one journaled command."""
        getattr(self, "_" + command["t"])(command)
        stored = command.get("idem")
        if stored is not None and command["t"] != "idem":
            self._idem(stored)

    def _reset(self, command: dict) -> None:
        doc = command["doc"]
        self.__init__()  # pylint: disable=unnecessary-dunder-call
        for team in doc["teams"]:
            self.teams[team["team_id"]] = team["token"]
            self.tokens[team["token"]] = ["team", team["team_id"]]
            self.issued.add(team["token"])
        for role in ("feed", "scanner", "ops"):
            self.roles[role] = doc[f"{role}_token"]
            self.tokens[doc[f"{role}_token"]] = [role]
            self.issued.add(doc[f"{role}_token"])
        for row in doc["deployments"]:
            self.deployments[row["deployment_id"]] = _deployment(row)

    def _release(self, command: dict) -> None:
        package, released = command["package"], command["version"]
        self.releases.setdefault(package, []).append(released)
        self.releases[package].sort(key=version)
        self.highest_day = max(self.highest_day, command["day"])

    def _advisory(self, command: dict) -> None:
        advisory = command["advisory"]
        self.advisories[advisory["advisory_id"]] = dict(advisory)
        self.highest_day = max(self.highest_day, advisory["published_day"])
        # §9: publication opens the exposures it starts to hold.
        for deployment_id, deployment in self.deployments.items():
            if advisory["package"] in deployment["packages"]:
                self._settle(deployment_id, advisory["published_day"])

    def _exploited(self, command: dict) -> None:
        self.advisories[command["advisory_id"]]["exploited_day"] = command["day"]
        self.highest_day = max(self.highest_day, command["day"])

    def _scan(self, command: dict) -> None:
        deployment = self.deployments[command["deployment_id"]]
        deployment["packages"] = dict(command["packages"])
        deployment["last_scan_day"] = command["day"]
        self.highest_day = max(self.highest_day, command["day"])
        self._settle(command["deployment_id"], command["day"])

    def _change(self, command: dict) -> None:
        deployment = self.deployments[command["deployment_id"]]
        if command.get("criticality") is not None:
            deployment["criticality"] = command["criticality"]
        if command.get("windows") is not None:
            deployment["windows"] = list(command["windows"])
        deployment["history"].append(
            [command["day"], deployment["criticality"], list(deployment["windows"])])
        self.highest_day = max(self.highest_day, command["day"])

    def _token(self, command: dict) -> None:
        target, token = command["target"], command["token"]
        if target[0] == "team":
            old = self.teams[target[1]]
            self.teams[target[1]] = token
        else:
            old = self.roles[target[0]]
            self.roles[target[0]] = token
        self.tokens.pop(old, None)
        self.tokens[token] = list(target)
        self.issued.add(token)
        self.highest_day = max(self.highest_day, command["day"])

    def _plan(self, command: dict) -> None:
        plan = {"day": command["day"], "slots": command["slots"],
                "upgrades": command["upgrades"]}
        self.plans[str(command["day"])] = plan
        self.highest_day = max(self.highest_day, command["day"])

    def _import(self, command: dict) -> None:
        self.__init__()  # pylint: disable=unnecessary-dunder-call
        saved = command["state"]
        self.highest_day = saved["highest_day"]
        self.teams = dict(saved["teams"])
        self.roles = dict(saved["roles"])
        self.tokens = {token: list(one) for token, one in saved["tokens"].items()}
        self.issued = set(saved["issued"])
        self.deployments = saved["deployments"]
        self.releases = saved["releases"]
        self.advisories = saved["advisories"]
        self.plans = saved["plans"]
        self.exposures = saved["exposures"]
        self.idem = saved["idem"]

    def _idem(self, record: dict) -> None:
        self.idem.setdefault(record["caller"], {})[record["key"]] = {
            "path": record["path"], "fingerprint": record["fingerprint"],
            "status": record["status"], "response": record["response"]}

    def _settle(self, deployment_id: str, day: int) -> None:
        """Open, keep or close this deployment's exposures after a scan or a publication."""
        deployment = self.deployments[deployment_id]
        holding = {}
        for advisory_id, advisory in self.advisories.items():
            running = deployment["packages"].get(advisory["package"])
            if running is not None and inside(running, advisory["ranges"]):
                holding[advisory_id] = (advisory["package"], running)
        held = {one["advisory_id"]: one for one in self.exposures
                if one["deployment_id"] == deployment_id and one["closed_day"] is None}
        for advisory_id, exposure in held.items():
            if advisory_id not in holding:
                exposure["closed_day"] = day
        for advisory_id, (package, running) in holding.items():
            exposure = held.get(advisory_id)
            if exposure is None:
                self.exposures.append({
                    "deployment_id": deployment_id, "advisory_id": advisory_id,
                    "package": package, "version": running, "opened_day": day,
                    "fix_by": fix_by(day, self.advisories[advisory_id]["severity"]),
                    "closed_day": None})
            else:
                exposure["version"] = running

    # ---- state transfer (§13) ------------------------------------------------------

    def dump(self) -> dict:
        """Everything this service knows, as plain JSON data."""
        return {"highest_day": self.highest_day, "teams": dict(self.teams),
                "roles": dict(self.roles),
                "tokens": {token: list(one) for token, one in self.tokens.items()},
                "issued": sorted(self.issued), "deployments": self.deployments,
                "releases": self.releases, "advisories": self.advisories,
                "plans": self.plans, "exposures": self.exposures, "idem": self.idem}


class Store:
    """The fleet plus a journal on disk: a command is durable before its answer is sent."""

    def __init__(self, folder: str):
        self.lock = threading.RLock()
        self.fleet = Fleet()
        self.seq = 0
        self.snapshot_seq = 0
        os.makedirs(folder, exist_ok=True)
        self._snapshot = os.path.join(folder, SNAPSHOT)
        self._journal = os.path.join(folder, JOURNAL)
        self._recover()
        self._out = open(self._journal, "ab", buffering=0)

    def _recover(self) -> None:
        if os.path.exists(self._snapshot):
            with open(self._snapshot, "r", encoding="utf-8") as handle:
                saved = json.load(handle)
            self.snapshot_seq = saved["seq"]
            self.fleet = Fleet()
            self.fleet._import({"state": saved["state"]})  # pylint: disable=protected-access
            self.seq = self.snapshot_seq
        if not os.path.exists(self._journal):
            return
        with open(self._journal, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    break        # a line torn by a kill: everything before it is whole
                if record["seq"] <= self.snapshot_seq:
                    continue
                self.fleet.apply(record["cmd"])
                self.seq = record["seq"]

    def commit(self, command: dict) -> None:
        """Journal `command` and apply it. Returns once it is on disk."""
        with self.lock:
            self.seq += 1
            line = json.dumps({"seq": self.seq, "cmd": command}, sort_keys=True,
                              separators=(",", ":")) + "\n"
            self._out.write(line.encode("utf-8"))
            os.fsync(self._out.fileno())
            self.fleet.apply(command)
            if self._out.tell() > COMPACT_BYTES:
                self._compact()

    def _compact(self) -> None:
        """Replace the journal with a snapshot of everything it holds."""
        self.snapshot_seq = self.seq
        partial = self._snapshot + ".partial"
        with open(partial, "w", encoding="utf-8") as handle:
            json.dump({"seq": self.seq, "state": self.fleet.dump()}, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(partial, self._snapshot)
        self._out.close()
        with open(self._journal, "wb") as handle:
            handle.flush()
            os.fsync(handle.fileno())
        self._out = open(self._journal, "ab", buffering=0)
