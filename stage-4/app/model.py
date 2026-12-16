"""The fleet: what the service knows, the rules of stages 1 to 4, and the journal.

Every state change is one `command`: a small JSON object that this module applies. A live
request journals its command (and the response it is about to send) before answering, and
replay after a restart applies the very same commands through the very same code, so a
restarted service is the one that answered before it died.

Stage 4 changes what an exposure is: it no longer opens and closes by day alone. Every
scan, publication, amendment and withdrawal is kept with the **moment** it was accepted —
`(day, sequence)`, ordered by day and then by acceptance order — and a deployment's
exposures are worked out by replaying those moments. A late scan therefore rewrites the
days it covers, an amendment changes what an advisory covers from its own moment on, and
the read-time rules (fix-by, `accepted_until`, `exploited`) use the advisory as it was on
the day read.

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
LATE = 14                            # stage 4: how many days a scan may lag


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
            "criticality": row["criticality"], "windows": list(row["windows"])}


class Fleet:
    """All state, and the rules that change it."""

    def __init__(self):
        self.highest_day = 0                     # §3
        self.seq = 0                             # the last moment sequence
        self.floor = 0                           # the earliest day `as_of` may name
        self.teams: dict[str, str] = {}          # team id -> its current token
        self.roles = {"feed": "", "scanner": "", "ops": ""}
        self.tokens: dict[str, list] = {}        # token -> the caller that holds it
        self.issued: set[str] = set()            # every token any caller has held (§5)
        self.deployments: dict[str, dict] = {}
        self.releases: dict[str, list[dict]] = {}  # key -> releases, ascending
        self.advisories: dict[str, dict] = {}
        self.plans: dict[str, dict] = {}         # str(day) -> plan
        self.freezes: list[dict] = []            # {"deployment_id", "from", "until", ...}
        self.acceptances: list[dict] = []        # accepted risk (stage 4)
        self.idem: dict[str, dict] = {}          # caller -> key -> completed response (§12)
        self.settings: dict[str, list] = {}      # deployment -> [[day, seq, criticality, windows]]
        self.scans: dict[str, list] = {}         # deployment -> [[day, seq, {key: version}]]
        self.marks: list[list] = []              # [[day, seq]] of accepted requests (stage 4)
        self.by_package: dict[str, list] = {}    # package key -> advisory ids
        self._history: dict[str, list] = {}      # deployment -> exposure records, now
        self._running: dict[str, dict] = {}      # deployment -> what it runs now
        self._held: dict[str, dict] = {}         # deployment -> advisory id -> open record
        self._built: set[str] = set()
        self._known: dict[int, dict] = {}        # cutoff -> deployment -> records

    # ---- reading -------------------------------------------------------------------

    def caller(self, token: str) -> list | None:
        """The caller holding `token`, or None when the token is unknown (§5)."""
        return self.tokens.get(token)

    def current(self, advisory: dict) -> tuple[list, int]:
        """The advisory's current `ranges` and `severity` (its last revision)."""
        last = advisory["revisions"][-1]
        return list(last[2]), last[3]

    def frozen(self, deployment_id: str, day: int) -> bool:
        """Whether `deployment_id` is frozen on `day` (stage 2, Freezes)."""
        return any(one["deployment_id"] == deployment_id
                   and one["from"] <= day <= one["until"] for one in self.freezes)

    def release_of(self, key: str, text: str) -> dict | None:
        """The release record of a package whose version is the same as `text`."""
        ecosystem, _ = split_key(key)
        for record in self.releases.get(key, ()):
            if order(ecosystem, record["version"]) == order(ecosystem, text):
                return record
        return None

    def needs(self, key: str, version: str) -> list[tuple[str, dict]]:
        """What the release of `key` running as `version` requires (stage 3, Requirements)."""
        record = self.release_of(key, version)
        if record is None:
            return []
        ecosystem, _ = split_key(key)
        return [(key_of(ecosystem, one["package"]), one["range"])
                for one in record.get("requires", ())]

    def holds(self, key: str, version: str | None, wanted: dict) -> bool:
        """Whether a requirement's range holds for `version` (None: not running)."""
        ecosystem, _ = split_key(key)
        return version is not None and inside(ecosystem, version, [wanted])

    def tops(self, running: dict) -> dict:
        """For each package key of `running`, the top-level package names that reach it
        (stage 3, Top-level packages)."""
        edges = {key: [dep for dep, _ in self.needs(key, version) if dep in running]
                 for key, version in running.items()}
        required = {dep for found in edges.values() for dep in found}
        via: dict[str, set] = {key: set() for key in running}
        for top in sorted(set(running) - required):
            name = split_key(top)[1]
            seen, stack = set(), [top]
            while stack:
                key = stack.pop()
                if key not in seen:
                    seen.add(key)
                    via[key].add(name)
                    stack.extend(edges.get(key, ()))
        return {key: sorted(names) for key, names in via.items()}

    def running_at(self, deployment_id: str, day: int, cutoff: int | None = None) -> dict:
        """What the deployment's last scan up to the end of `day` reported (stage 4)."""
        best = None
        for when, seq, packages in self.scans.get(deployment_id, ()):
            if when <= day and (cutoff is None or seq < cutoff):
                if best is None or (when, seq) > (best[0], best[1]):
                    best = (when, seq, packages)
        return best[2] if best is not None else {}

    def running_now(self, deployment_id: str) -> dict:
        """What the deployment runs now (its last scan, ordered by day then acceptance)."""
        self._ensure(deployment_id)
        return self._running.get(deployment_id, {})

    def last_scan_day(self, deployment_id: str, day: int | None = None,
                      cutoff: int | None = None) -> int | None:
        """The highest scan day, at the end of `day` when given (stage 4, Late scans)."""
        days = [when for when, seq, _ in self.scans.get(deployment_id, ())
                if (day is None or when <= day) and (cutoff is None or seq < cutoff)]
        return max(days, default=None)

    def settings_at(self, deployment_id: str, day: int,
                    cutoff: int | None = None) -> tuple[int, list]:
        """A deployment's criticality and windows at the end of `day`."""
        for when, seq, criticality, windows in reversed(
                self.settings.get(deployment_id, ())):
            if when <= day and (cutoff is None or seq < cutoff):
                return criticality, list(windows)
        row = self.deployments[deployment_id]
        return row["criticality"], list(row["windows"])

    def severity_on(self, advisory_id: str, day: int, cutoff: int | None = None) -> int | None:
        """The advisory's severity at the end of `day` (stage 4, Exposures over time)."""
        best = None
        for when, seq, _, severity in self.advisories[advisory_id]["revisions"]:
            if when > day:
                break
            if cutoff is None or seq < cutoff:
                best = severity
        return best

    def exploited_at(self, advisory_id: str, day: int, cutoff: int | None = None) -> bool:
        """Whether the advisory was flagged exploited on or before `day`."""
        advisory = self.advisories[advisory_id]
        exploited, seq = advisory["exploited_day"], advisory["exploited_seq"]
        if exploited is None:
            return False
        if cutoff is not None and (seq is None or seq >= cutoff):
            return False
        return exploited <= day

    def accepted_until(self, deployment_id: str, advisory_id: str, day: int,
                       cutoff: int | None = None) -> int | None:
        """The highest `until` of the acceptances covering `day`, or None (stage 4)."""
        best = None
        for one in self.acceptances:
            if one["deployment_id"] != deployment_id or one["advisory_id"] != advisory_id:
                continue
            if not one["from"] <= day <= one["until"]:
                continue
            if cutoff is not None and one["seq"] >= cutoff:
                continue
            if best is None or one["until"] > best:
                best = one["until"]
        return best

    def exposed_now(self, deployment_id: str, advisory_id: str) -> bool:
        """Whether the deployment has an open exposure to the advisory now (stage 4)."""
        self._ensure(deployment_id)
        return advisory_id in self._held[deployment_id]

    def cutoff(self, known: int) -> int | None:
        """The sequence of the first accepted request with a day above `known` (stage 4)."""
        for day, seq in self.marks:
            if day > known:
                return seq
        return None

    def open_exposures(self) -> list[dict]:
        """Every exposure that still holds, unordered."""
        found = []
        for deployment_id in self.deployments:
            self._ensure(deployment_id)
            found.extend(one for one in self._history[deployment_id]
                         if one["closed_day"] is None)
        return found

    def history(self, deployment_id: str, cutoff: int | None = None) -> list[dict]:
        """Every exposure of a deployment, as worked out from its moments."""
        if cutoff is None:
            self._ensure(deployment_id)
            return self._history[deployment_id]
        cache = self._known.setdefault(cutoff, {})
        if deployment_id not in cache:
            cache[deployment_id] = self._replay(deployment_id, cutoff)[0]
        return cache[deployment_id]

    # ---- moments (stage 4, "Exposures over time") -----------------------------------

    def _covering(self, advisory: dict, moment: tuple) -> tuple[list, int] | None:
        """The advisory's ranges and severity at `moment`, or None when it covers nothing."""
        gone = advisory.get("withdrawn")
        if gone is not None and (gone[0], gone[1]) <= moment:
            return None
        known = None
        for when, seq, ranges, severity in advisory["revisions"]:
            if (when, seq) <= moment:
                known = (ranges, severity)
            else:
                break
        return known

    def _apply(self, deployment_id: str, day: int, seq: int, packages: dict,
               check) -> None:
        """Move one deployment to moment `(day, seq)` for the advisories in `check`."""
        held = self._held[deployment_id]
        records = self._history[deployment_id]
        for advisory_id in check:
            advisory = self.advisories[advisory_id]
            key = key_of(advisory["ecosystem"], advisory["package"])
            version = packages.get(key)
            then = self._covering(advisory, (day, seq))
            if version is not None and then is not None and \
                    inside(advisory["ecosystem"], version, then[0]):
                if advisory_id not in held:
                    record = {"deployment_id": deployment_id, "advisory_id": advisory_id,
                              "opened_day": day, "closed_day": None}
                    held[advisory_id] = record
                    records.append(record)
            else:
                record = held.pop(advisory_id, None)
                if record is not None:
                    record["closed_day"] = day

    def _replay(self, deployment_id: str, cutoff: int | None) -> tuple[list, dict, dict]:
        """A deployment's exposure history, replayed from its scans and the advisories on the
        packages it has ever run, as if only requests before `cutoff` were accepted."""
        scans = [one for one in self.scans.get(deployment_id, ())
                 if cutoff is None or one[1] < cutoff]
        keys = set()
        for _, _, packages in scans:
            keys.update(packages)
        moments = [(when, seq, packages, None) for when, seq, packages in scans]
        for advisory_id in sorted(self.advisories):
            advisory = self.advisories[advisory_id]
            if key_of(advisory["ecosystem"], advisory["package"]) not in keys:
                continue
            for when, seq, _, _ in advisory["revisions"]:
                if cutoff is None or seq < cutoff:
                    moments.append((when, seq, None, advisory_id))
            gone = advisory.get("withdrawn")
            if gone is not None and (cutoff is None or gone[1] < cutoff):
                moments.append((gone[0], gone[1], None, advisory_id))
        moments.sort(key=lambda one: (one[0], one[1]))
        records: list[dict] = []
        running: dict = {}
        held: dict = {}
        for day, seq, packages, advisory_id in moments:
            if packages is not None:
                check = set(held)
                for key in set(running) | set(packages):
                    check.update(self.by_package.get(key, ()))
                running = packages
            else:
                check = {advisory_id}
            for found in check:
                advisory = self.advisories[found]
                key = key_of(advisory["ecosystem"], advisory["package"])
                version = running.get(key)
                then = self._covering(advisory, (day, seq))
                if version is not None and then is not None and \
                        inside(advisory["ecosystem"], version, then[0]):
                    if found not in held:
                        record = {"deployment_id": deployment_id, "advisory_id": found,
                                  "opened_day": day, "closed_day": None}
                        held[found] = record
                        records.append(record)
                else:
                    record = held.pop(found, None)
                    if record is not None:
                        record["closed_day"] = day
        return records, running, held

    def _ensure(self, deployment_id: str) -> None:
        """Build a deployment's history on first use."""
        if deployment_id not in self._built:
            records, running, held = self._replay(deployment_id, None)
            self._history[deployment_id] = records
            self._running[deployment_id] = running
            self._held[deployment_id] = held
            self._built.add(deployment_id)

    def _rebuild(self, deployment_id: str) -> None:
        """Work a deployment's history out again, after a scan dated before other moments."""
        records, running, held = self._replay(deployment_id, None)
        self._history[deployment_id] = records
        self._running[deployment_id] = running
        self._held[deployment_id] = held
        self._built.add(deployment_id)

    def weight(self, record: dict, day: int, cutoff: int | None = None) -> int:
        """The exposure's weight on `day` (§11, stage 4: accepted risk weighs nothing)."""
        deployment_id, advisory_id = record["deployment_id"], record["advisory_id"]
        severity = self.severity_on(advisory_id, day, cutoff)
        if self.accepted_until(deployment_id, advisory_id, day, cutoff) is not None:
            return 0
        criticality, _ = self.settings_at(deployment_id, day, cutoff)
        exploited = self.exploited_at(advisory_id, day, cutoff)
        due = fix_by(record["opened_day"], severity)
        return (criticality * severity * (10 if exploited else 1)
                * (5 if day > due else 1))

    # ---- plans ---------------------------------------------------------------------

    def broken(self, deployment_id: str, upgrades: list[dict]):
        """The first requirement on or of a package `upgrades` move on `deployment_id` that
        does not hold once they are carried out together (stage 3, Plans)."""
        running = dict(self.running_now(deployment_id))
        moved = set()
        for upgrade in upgrades:
            if upgrade["deployment_id"] == deployment_id:
                key = key_of(upgrade["ecosystem"], upgrade["package"])
                running[key] = upgrade["version"]
                moved.add(key)
        for key, version in running.items():
            for dep, wanted in self.needs(key, version):
                if (key in moved or dep in moved) and \
                        not self.holds(dep, running.get(dep), wanted):
                    return key, version, dep, wanted, running.get(dep)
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
        """The upgrades of the plan for `day`, following the policy of stage 3, "A starting
        policy", with stage 4's accepted risk: an exposure accepted on the plan's day is not
        counted (rule 4) and weighs nothing."""
        ranked = []
        for record in self.open_exposures():
            deployment_id, advisory_id = record["deployment_id"], record["advisory_id"]
            deployment = self.deployments[deployment_id]
            if day % 7 not in deployment["windows"] or self.frozen(deployment_id, day):
                continue
            if self.accepted_until(deployment_id, advisory_id, day) is not None:
                continue
            advisory = self.advisories[advisory_id]
            key = key_of(advisory["ecosystem"], advisory["package"])
            running = self.running_now(deployment_id).get(key)
            if running is None:
                continue
            ranges, _ = self.current(advisory)
            targets = self.closers(key, running, ranges)
            if not targets:
                continue
            ranked.append((self.weight(record, day), deployment_id, advisory_id, key, targets))
        ranked.sort(key=lambda one: (-one[0], one[1], one[2]))
        upgrades: list[dict] = []
        done: set[tuple[str, str]] = set()
        while True:
            added = False
            for _, deployment_id, _, key, targets in ranked:
                if (deployment_id, key) in done:
                    continue
                ecosystem, package = split_key(key)
                for target in targets:
                    upgrade = {"deployment_id": deployment_id, "ecosystem": ecosystem,
                               "package": package, "version": target}
                    trial = upgrades + [upgrade]
                    if self.slots_of(trial) <= slots and \
                            self.broken(deployment_id, trial) is None:
                        upgrades = trial
                        done.add((deployment_id, key))
                        added = True
                        break
                if added:
                    break
            if added:
                continue
            for _, deployment_id, _, key, targets in ranked:
                if (deployment_id, key) in done:
                    continue
                extra = self.closing_set(slots, upgrades, done, deployment_id, key, targets)
                if extra is not None:
                    for upgrade in extra:
                        upgrades.append(upgrade)
                        done.add((upgrade["deployment_id"],
                                  key_of(upgrade["ecosystem"], upgrade["package"])))
                    added = True
                    break
            if not added:
                return upgrades

    def closing_set(self, slots: int, upgrades: list[dict], done: set,
                    deployment_id: str, key: str, targets: list[str]) -> list[dict] | None:
        """The smallest set of upgrades of `deployment_id` that rule 3 lets join `upgrades`
        together and that moves `key` to one of `targets` within `slots` (rule 4), or None."""
        running = self.running_now(deployment_id)
        best = None
        most = min(slots, 8)              # the smallest sets are shallow; deeper sets are rare
        for target in targets:
            chosen = {key: target}
            found = None
            for size in range(1, most + 1):
                found = self._repair(slots, upgrades, done, deployment_id, running,
                                     chosen, size - 1, {})
                if found is not None:
                    break
            if found is None:             # rule 4 needs a set, not the smallest one
                found = self._repair(slots, upgrades, done, deployment_id, running,
                                     chosen, slots, {})
            if found is not None and (best is None or len(found) < len(best)
                                      or (len(found) == len(best) and
                                          self.slots_of(upgrades + found) <
                                          self.slots_of(upgrades + best))):
                best = found
        return best

    def _repair(self, slots: int, upgrades: list[dict], done: set, deployment_id: str,
                running: dict, chosen: dict, budget: int,
                memo: dict) -> list[dict] | None:
        """A consistent completion of `chosen` with at most `budget` more upgrades, or None."""
        state = frozenset(chosen.items())
        if memo.get(state, -1) >= budget:
            return None
        memo[state] = budget
        extra = [{"deployment_id": deployment_id, **self.named(key), "version": version}
                 for key, version in chosen.items()]
        if self.slots_of(upgrades + extra) > slots:
            return None
        problem = self.broken(deployment_id, upgrades + extra)
        if problem is None:
            return extra
        if budget <= 0:
            return None
        holder, _, dep, wanted, _ = problem
        options = [(dep, version) for version in self._newer(deployment_id, dep, running, done)
                   if dep not in chosen and self.holds(dep, version, wanted)]
        options += [(holder, version)
                    for version in self._newer(deployment_id, holder, running, done)
                    if holder not in chosen]
        for package, version in options:
            found = self._repair(slots, upgrades, done, deployment_id, running,
                                 {**chosen, package: version}, budget - 1, memo)
            if found is not None:
                return found
        return None

    def _newer(self, deployment_id: str, key: str, running: dict, done: set) -> list[str]:
        """Released, non-yanked versions of `key` newer than the one running."""
        if (deployment_id, key) in done or key not in running:
            return []
        ecosystem, _ = split_key(key)
        at = order(ecosystem, running[key])
        return [record["version"] for record in self.releases.get(key, ())
                if not record["yanked"] and order(ecosystem, record["version"]) > at]

    @staticmethod
    def named(key: str) -> dict:
        """How a request and a record name an internal package key."""
        ecosystem, package = split_key(key)
        return {"ecosystem": ecosystem, "package": package}

    # ---- writing -------------------------------------------------------------------

    def apply(self, command: dict) -> None:
        """Apply one journaled command."""
        self._known.clear()
        getattr(self, "_" + command["t"])(command)
        if command["t"] not in ("idem", "reset", "import") and \
                command.get("_seq") is not None:
            self.seq = max(self.seq, command["_seq"])
            if "day" in command:
                self.marks.append([command["day"], command["_seq"]])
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
            deployment = _deployment(row)
            self.deployments[row["deployment_id"]] = deployment
            self.settings[row["deployment_id"]] = [[0, 0, row["criticality"],
                                                     list(row["windows"])]]
            self.scans[row["deployment_id"]] = []

    def _release(self, command: dict) -> None:
        key = key_of(command["ecosystem"], command["package"])
        record = {"version": command["version"], "day": command["day"], "yanked": False,
                  "requires": [dict(one) for one in command.get("requires", ())]}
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
                             "day": command["day"], "seq": command["_seq"]})
        self.highest_day = max(self.highest_day, command["day"])

    def _advisory(self, command: dict) -> None:
        row = command["advisory"]
        day, seq = row["published_day"], command["_seq"]
        key = key_of(row["ecosystem"], row["package"])
        self.advisories[row["advisory_id"]] = {
            "advisory_id": row["advisory_id"], "ecosystem": row["ecosystem"],
            "package": row["package"], "likelihood": row["likelihood"],
            "published_day": day, "exploited_day": None, "exploited_seq": None,
            "amended_day": None, "withdrawn_day": None, "withdrawn": None,
            "revisions": [[day, seq, [dict(one) for one in row["ranges"]],
                           row["severity"]]]}
        self.by_package.setdefault(key, []).append(row["advisory_id"])
        self.highest_day = max(self.highest_day, day)
        for deployment_id in list(self.deployments):
            self._ensure(deployment_id)
            if key in self._running[deployment_id]:
                self._apply(deployment_id, day, seq,
                            self._running[deployment_id], {row["advisory_id"]})

    def _amendment(self, command: dict) -> None:
        advisory = self.advisories[command["advisory_id"]]
        ranges, severity = self.current(advisory)
        if command.get("ranges") is not None:
            ranges = [dict(one) for one in command["ranges"]]
        if command.get("severity") is not None:
            severity = command["severity"]
        day, seq = command["day"], command["_seq"]
        advisory["revisions"].append([day, seq, ranges, severity])
        advisory["amended_day"] = day
        self.highest_day = max(self.highest_day, day)
        self._retell(command["advisory_id"], day, seq)

    def _withdrawal(self, command: dict) -> None:
        advisory = self.advisories[command["advisory_id"]]
        day, seq = command["day"], command["_seq"]
        advisory["withdrawn"] = [day, seq]
        advisory["withdrawn_day"] = day
        self.highest_day = max(self.highest_day, day)
        self._retell(command["advisory_id"], day, seq)

    def _retell(self, advisory_id: str, day: int, seq: int) -> None:
        """Move every deployment that runs the advisory's package to a new moment."""
        advisory = self.advisories[advisory_id]
        key = key_of(advisory["ecosystem"], advisory["package"])
        for deployment_id in list(self.deployments):
            self._ensure(deployment_id)
            if key in self._running[deployment_id]:
                self._apply(deployment_id, day, seq,
                            self._running[deployment_id], {advisory_id})

    def _exploited(self, command: dict) -> None:
        advisory = self.advisories[command["advisory_id"]]
        advisory["exploited_day"] = command["exploited_day"]
        advisory["exploited_seq"] = command["_seq"]
        self.highest_day = max(self.highest_day, command["day"])

    def _acceptance(self, command: dict) -> None:
        self.acceptances.append({"deployment_id": command["deployment_id"],
                                 "advisory_id": command["advisory_id"],
                                 "from": command["day"], "until": command["until"],
                                 "day": command["day"], "seq": command["_seq"]})
        self.highest_day = max(self.highest_day, command["day"])

    def _scan(self, command: dict) -> None:
        deployment_id, day, seq = (command["deployment_id"], command["day"],
                                   command["_seq"])
        packages = {key_of(one["ecosystem"], one["package"]): one["version"]
                    for one in command["packages"]}
        before = self.highest_day
        self._ensure(deployment_id)
        self.scans.setdefault(deployment_id, []).append([day, seq, packages])
        self.highest_day = max(self.highest_day, day)
        if day >= before:
            held = self._held[deployment_id]
            check = set(held)
            for key in set(self._running[deployment_id]) | set(packages):
                check.update(self.by_package.get(key, ()))
            self._apply(deployment_id, day, seq, packages, check)
            self._running[deployment_id] = packages
        else:
            self._rebuild(deployment_id)

    def _change(self, command: dict) -> None:
        deployment = self.deployments[command["deployment_id"]]
        if command.get("criticality") is not None:
            deployment["criticality"] = command["criticality"]
        if command.get("windows") is not None:
            deployment["windows"] = list(command["windows"])
        self.settings.setdefault(command["deployment_id"], []).append(
            [command["day"], command["_seq"], deployment["criticality"],
             list(deployment["windows"])])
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
        self.seq = saved.get("seq", 0)
        self.floor = saved.get("floor", 0)
        self.teams = dict(saved["teams"])
        self.roles = dict(saved["roles"])
        self.tokens = {token: list(one) for token, one in saved["tokens"].items()}
        self.issued = set(saved["issued"])
        self.deployments = {name: {field: row[field] for field in
                                   ("deployment_id", "team_id", "criticality", "windows")}
                            for name, row in saved["deployments"].items()}
        self.releases = saved["releases"]
        self.advisories = saved["advisories"]
        self.plans = saved["plans"]
        self.freezes = saved["freezes"]
        self.acceptances = saved.get("acceptances", [])
        self.idem = saved["idem"]
        self.settings = {key: [list(one) for one in rows]
                         for key, rows in saved.get("settings", {}).items()}
        self.scans = {key: [[one[0], one[1], dict(one[2])] for one in rows]
                      for key, rows in saved.get("scans", {}).items()}
        self.marks = [list(one) for one in saved.get("marks", [])]
        for advisory_id, advisory in self.advisories.items():
            advisory.setdefault("exploited_seq", 0)
            self.by_package.setdefault(
                key_of(advisory["ecosystem"], advisory["package"]), []).append(advisory_id)

    def _idem(self, record: dict) -> None:
        self.idem.setdefault(record["caller"], {})[record["key"]] = {
            "path": record["path"], "fingerprint": record["fingerprint"],
            "status": record["status"], "response": record["response"]}

    # ---- state transfer (§13) ------------------------------------------------------

    def dump(self) -> dict:
        """Everything this service knows, as plain JSON data."""
        return {"highest_day": self.highest_day, "seq": self.seq, "floor": self.floor,
                "teams": dict(self.teams), "roles": dict(self.roles),
                "tokens": {token: list(one) for token, one in self.tokens.items()},
                "issued": sorted(self.issued), "deployments": self.deployments,
                "releases": self.releases, "advisories": self.advisories,
                "plans": self.plans, "freezes": self.freezes,
                "acceptances": self.acceptances, "idem": self.idem,
                "settings": self.settings, "scans": self.scans, "marks": self.marks}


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
            command = {**command, "_seq": self.fleet.seq + 1}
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
