"""The fleet: what the service knows, the rules of stage 1 and stage 2, and the journal.

Every state change is one `command`: a small JSON object that this module applies. A live
request journals its command (and the response it is about to send) before answering, and
replay after a restart applies the very same commands through the very same code, so a
restarted service is the one that answered before it died.

Packages are keyed by `"<ecosystem>/<package>"` inside this module; the wire format always
names the ecosystem and the package as two fields.
"""
from __future__ import annotations

import json
import os
import threading

from .versions import fix_by, inside, order

COMPACT_BYTES = 8 * 1024 * 1024      # journal size that triggers a snapshot
SNAPSHOT = "state.json"
JOURNAL = "journal.log"


def key_of(ecosystem: str, package: str) -> str:
    """The internal key of a package."""
    return f"{ecosystem}/{package}"


def split_key(key: str) -> tuple[str, str]:
    """The ecosystem and package of an internal key."""
    ecosystem, _, package = key.partition("/")
    return ecosystem, package


def _deployment(row: dict) -> dict:
    """A deployment's record, before any scan (§4, §8)."""
    return {"deployment_id": row["deployment_id"], "team_id": row["team_id"],
            "criticality": row["criticality"], "windows": list(row["windows"]),
            "packages": {}, "last_scan_day": None}


class Fleet:
    """All state, and the rules that change it."""

    def __init__(self):
        self.highest_day = 0                     # §3
        self.teams: dict[str, str] = {}          # team id -> its current token
        self.roles = {"feed": "", "scanner": "", "ops": ""}
        self.tokens: dict[str, list] = {}        # token -> the caller that holds it
        self.issued: set[str] = set()            # every token any caller has held (§5)
        self.deployments: dict[str, dict] = {}
        self.releases: dict[str, list[dict]] = {}  # key -> releases, ascending
        self.advisories: dict[str, dict] = {}
        self.plans: dict[str, dict] = {}         # str(day) -> plan
        self.exposures: list[dict] = []          # every exposure, closed ones included
        self.freezes: list[dict] = []            # {"deployment_id", "from", "until", "day"}
        self.idem: dict[str, dict] = {}          # caller -> key -> completed response (§12)

    # ---- reading -------------------------------------------------------------------

    def caller(self, token: str) -> list | None:
        """The caller holding `token`, or None when the token is unknown (§5)."""
        return self.tokens.get(token)

    def open_exposures(self) -> list[dict]:
        """Every exposure that still holds, unordered."""
        return [one for one in self.exposures if one["closed_day"] is None]

    def frozen(self, deployment_id: str, day: int) -> bool:
        """Whether `deployment_id` is frozen on `day` (stage 2, Freezes)."""
        return any(one["deployment_id"] == deployment_id
                   and one["from"] <= day <= one["until"] for one in self.freezes)

    def weight(self, exposure: dict, day: int) -> int:
        """The exposure's weight on `day` (§11)."""
        advisory = self.advisories[exposure["advisory_id"]]
        deployment = self.deployments[exposure["deployment_id"]]
        exploited = advisory["exploited_day"]
        return (deployment["criticality"] * advisory["severity"]
                * (10 if exploited is not None and exploited <= day else 1)
                * (5 if day > exposure["fix_by"] else 1))

    def release_of(self, key: str, text: str) -> dict | None:
        """The release record of a package whose version is the same as `text`."""
        ecosystem, _ = split_key(key)
        for record in self.releases.get(key, ()):
            if order(ecosystem, record["version"]) == order(ecosystem, text):
                return record
        return None

    def closers(self, key: str, running: str, ranges: list[dict]) -> list[str]:
        """Released, non-yanked versions of `key` newer than `running` outside `ranges`,
        oldest first (stage 2, A starting policy)."""
        ecosystem, _ = split_key(key)
        at = order(ecosystem, running)
        return [record["version"] for record in self.releases.get(key, ())
                if not record["yanked"] and order(ecosystem, record["version"]) > at
                and not inside(ecosystem, record["version"], ranges)]

    def slots_of(self, upgrades: list[dict]) -> int:
        """The slots a list of upgrades takes (stage 2, Plans)."""
        groups, plain = set(), 0
        for upgrade in upgrades:
            if upgrade["ecosystem"] == "plain":
                plain += 1
            else:
                groups.add((upgrade["ecosystem"], upgrade["package"],
                            order(upgrade["ecosystem"], upgrade["version"])))
        return len(groups) + plain

    def plan_for(self, day: int, slots: int) -> list[dict]:
        """The upgrades of the plan for `day`, following the policy of stage 2 §14: open
        exposures a released upgrade would close, heaviest first, then the lower deployment
        id and advisory id; the oldest version that closes and fits the slots; the walk goes
        on to the end of the list."""
        ranked = []
        for exposure in self.open_exposures():
            deployment = self.deployments[exposure["deployment_id"]]
            if day % 7 not in deployment["windows"] or self.frozen(exposure["deployment_id"],
                                                                   day):
                continue
            advisory = self.advisories[exposure["advisory_id"]]
            key = key_of(advisory["ecosystem"], advisory["package"])
            running = deployment["packages"].get(key)
            if running is None:
                continue
            targets = self.closers(key, running, advisory["ranges"])
            if not targets:
                continue
            ranked.append((self.weight(exposure, day), exposure["deployment_id"],
                           exposure["advisory_id"], key, targets))
        ranked.sort(key=lambda one: (-one[0], one[1], one[2]))
        upgrades: list[dict] = []
        done: set[tuple[str, str]] = set()
        for _, deployment_id, _, key, targets in ranked:
            if (deployment_id, key) in done:
                continue
            ecosystem, package = split_key(key)
            for target in targets:
                upgrade = {"deployment_id": deployment_id, "ecosystem": ecosystem,
                           "package": package, "version": target}
                if self.slots_of(upgrades + [upgrade]) <= slots:
                    upgrades.append(upgrade)
                    done.add((deployment_id, key))
                    break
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
        key = key_of(command["ecosystem"], command["package"])
        record = {"version": command["version"], "day": command["day"], "yanked": False}
        self.releases.setdefault(key, []).append(record)
        ecosystem, _ = split_key(key)
        self.releases[key].sort(key=lambda one: order(ecosystem, one["version"]))
        self.highest_day = max(self.highest_day, command["day"])

    def _yank(self, command: dict) -> None:
        key = key_of(command["ecosystem"], command["package"])
        record = self.release_of(key, command["version"])
        if record is not None:
            record["yanked"] = True
        self.highest_day = max(self.highest_day, command["day"])

    def _freeze(self, command: dict) -> None:
        self.freezes.append({"deployment_id": command["deployment_id"],
                             "from": command["from"], "until": command["until"],
                             "day": command["day"]})
        self.highest_day = max(self.highest_day, command["day"])

    def _advisory(self, command: dict) -> None:
        advisory = command["advisory"]
        self.advisories[advisory["advisory_id"]] = dict(advisory)
        self.highest_day = max(self.highest_day, advisory["published_day"])
        key = key_of(advisory["ecosystem"], advisory["package"])
        # §9: publication opens the exposures it starts to hold.
        for deployment_id, deployment in self.deployments.items():
            if key in deployment["packages"]:
                self._settle(deployment_id, advisory["published_day"])

    def _exploited(self, command: dict) -> None:
        self.advisories[command["advisory_id"]]["exploited_day"] = command["day"]
        self.highest_day = max(self.highest_day, command["day"])

    def _scan(self, command: dict) -> None:
        deployment = self.deployments[command["deployment_id"]]
        deployment["packages"] = {key_of(one["ecosystem"], one["package"]): one["version"]
                                  for one in command["packages"]}
        deployment["last_scan_day"] = command["day"]
        self.highest_day = max(self.highest_day, command["day"])
        self._settle(command["deployment_id"], command["day"])

    def _change(self, command: dict) -> None:
        deployment = self.deployments[command["deployment_id"]]
        if command.get("criticality") is not None:
            deployment["criticality"] = command["criticality"]
        if command.get("windows") is not None:
            deployment["windows"] = list(command["windows"])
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
        self.freezes = saved["freezes"]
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
            key = key_of(advisory["ecosystem"], advisory["package"])
            running = deployment["packages"].get(key)
            if running is not None and inside(advisory["ecosystem"], running,
                                              advisory["ranges"]):
                holding[advisory_id] = (key, running)
        held = {one["advisory_id"]: one for one in self.exposures
                if one["deployment_id"] == deployment_id and one["closed_day"] is None}
        for advisory_id, exposure in held.items():
            if advisory_id not in holding:
                exposure["closed_day"] = day
        for advisory_id, (key, running) in holding.items():
            exposure = held.get(advisory_id)
            if exposure is None:
                advisory = self.advisories[advisory_id]
                ecosystem, package = split_key(key)
                self.exposures.append({
                    "deployment_id": deployment_id, "advisory_id": advisory_id,
                    "ecosystem": ecosystem, "package": package, "version": running,
                    "opened_day": day,
                    "fix_by": fix_by(day, advisory["severity"]),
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
                "plans": self.plans, "exposures": self.exposures,
                "freezes": self.freezes, "idem": self.idem}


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
