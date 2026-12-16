"""The HTTP API: validation, the check order of §4, and one handler per endpoint."""
from __future__ import annotations

import hashlib
import json
import re

from .dashboard import PAGE
from .model import LATE, key_of
from .versions import ECOSYSTEMS, fix_by, is_ident, is_package, is_version, order

MAX_KEY = 200                  # §12
FORMAT = "exposure-state"      # §13, this service's own export format
VERSION = 4                    # stage 4's state shape; 1, 2 and 3 are earlier stages' exports


class Failure(Exception):
    """An answer that is not a success, with the status and code of spec §4."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

    @property
    def body(self) -> dict:
        """The error envelope."""
        return {"error": {"code": self.code, "message": self.message}}


def failed(message: str):
    """Raise a 422 validation_failed."""
    raise Failure(422, "validation_failed", message)


# ---- reading a request body ------------------------------------------------------

def _object(value, allowed: tuple) -> dict:
    if not isinstance(value, dict):
        failed("the body must be a JSON object")
    extra = sorted(set(value) - set(allowed))
    if extra:
        failed(f"unexpected field(s): {', '.join(extra)}")
    return value


def _field(body: dict, name: str):
    if name not in body:
        failed(f"{name} is required")
    return body[name]


def _text(body: dict, name: str) -> str:
    value = _field(body, name)
    if not isinstance(value, str) or not value:
        failed(f"{name} must be a non-empty string")
    return value


def _number(body: dict, name: str, low: int, high: int | None) -> int:
    value = _field(body, name)
    if isinstance(value, bool) or not isinstance(value, int):
        failed(f"{name} must be an integer")
    if value < low or (high is not None and value > high):
        failed(f"{name} is out of range")
    return value


def _ident(body: dict, name: str) -> str:
    value = _field(body, name)
    if not is_ident(value):
        failed(f"{name} is not an id")
    return value


def _package(body: dict, name: str = "package") -> str:
    value = _field(body, name)
    if not is_package(value):
        failed(f"{name} is not a package name")
    return value


def _ecosystem(body: dict, name: str = "ecosystem") -> str:
    """The ecosystem a record names; absent means `plain` (stage 2, Ecosystems)."""
    value = body.get(name, "plain")
    if value not in ECOSYSTEMS:
        failed(f"{name} must be one of {', '.join(ECOSYSTEMS)}")
    return value


def _version(body: dict, ecosystem: str, name: str = "version") -> str:
    value = _field(body, name)
    if not is_version(ecosystem, value):
        failed(f"{name} is not a version of {ecosystem}")
    return value


def _list(body: dict, name: str) -> list:
    value = _field(body, name)
    if not isinstance(value, list):
        failed(f"{name} must be a list")
    return value


def _windows(body: dict, name: str = "windows") -> list[int]:
    value = _list(body, name)
    if not value:
        failed("windows must not be empty")
    days = []
    for one in value:
        if isinstance(one, bool) or not isinstance(one, int) or not 0 <= one <= 6:
            failed("a window must be an integer from 0 to 6")
        if one in days:
            failed("windows must be distinct")
        days.append(one)
    return days


def _json(raw: bytes):
    """The request body as JSON; a body that is not JSON is a validation failure (§4)."""
    if not raw:
        failed("a JSON body is required")
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        failed("the body is not JSON")


def _canonical(value) -> str:
    """A body as one comparable string: key order and spacing do not matter (§12)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


# ---- request bodies --------------------------------------------------------------

def _reset_body(raw) -> dict:
    body = _object(raw, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    teams, team_ids, tokens = [], set(), set()
    for item in _list(body, "teams"):
        row = _object(item, ("team_id", "token"))
        team_id, token = _ident(row, "team_id"), _text(row, "token")
        if team_id in team_ids:
            failed("team ids must be unique")
        if token in tokens:
            failed("tokens must be unique")
        team_ids.add(team_id)
        tokens.add(token)
        teams.append({"team_id": team_id, "token": token})
    deployments, deployment_ids = [], set()
    for item in _list(body, "deployments"):
        row = _object(item, ("deployment_id", "team_id", "criticality", "windows"))
        deployment_id, team_id = _ident(row, "deployment_id"), _ident(row, "team_id")
        if deployment_id in deployment_ids:
            failed("deployment ids must be unique")
        if team_id not in team_ids:
            failed("a deployment's team must be listed")
        deployment_ids.add(deployment_id)
        deployments.append({"deployment_id": deployment_id, "team_id": team_id,
                            "criticality": _number(row, "criticality", 1, 5),
                            "windows": _windows(row)})
    doc = {"teams": teams, "deployments": deployments}
    for role in ("feed", "scanner", "ops"):
        token = _text(body, f"{role}_token")
        if token in tokens:
            failed("tokens must be unique")
        tokens.add(token)
        doc[f"{role}_token"] = token
    return doc


def _release_body(raw) -> dict:
    body = _object(raw, ("ecosystem", "package", "version", "day", "requires"))
    ecosystem = _ecosystem(body)
    package = _package(body)
    return {"ecosystem": ecosystem, "package": package,
            "version": _version(body, ecosystem), "day": _number(body, "day", 0, None),
            "requires": _requires(body, ecosystem, package)}


def _requires(body: dict, ecosystem: str, package: str) -> list[dict]:
    """A release's `requires` (stage 3, Requirements): at most 10, each naming another
    package of the same ecosystem with a range in that ecosystem's order."""
    if "requires" not in body:
        return []
    value = body["requires"]
    if not isinstance(value, list):
        failed("requires must be a list")
    if len(value) > 10:
        failed("requires holds at most 10 requirements")
    parsed, seen = [], set()
    for item in value:
        row = _object(item, ("package", "range"))
        required = _package(row)
        if required == package:
            failed("a release cannot require itself")
        if required in seen:
            failed("a requirement names each package at most once")
        seen.add(required)
        wanted = _object(_field(row, "range"), ("introduced", "fixed"))
        introduced, fixed = wanted.get("introduced"), wanted.get("fixed")
        if introduced is not None and not is_version(ecosystem, introduced):
            failed("introduced is not a version of the release's ecosystem")
        if fixed is not None and not is_version(ecosystem, fixed):
            failed("fixed is not a version of the release's ecosystem")
        if introduced is not None and fixed is not None and \
                order(ecosystem, introduced) >= order(ecosystem, fixed):
            failed("introduced must be older than fixed")
        parsed.append({"package": required,
                       "range": {"introduced": introduced, "fixed": fixed}})
    return parsed


def _ranges_value(value, ecosystem: str) -> list[dict]:
    """A `ranges` field, each range as in §7, in the ecosystem's order."""
    if not isinstance(value, list):
        failed("ranges must be a list")
    if not 1 <= len(value) <= 10:
        failed("ranges holds 1 to 10 ranges")
    parsed = []
    for item in value:
        row = _object(item, ("introduced", "fixed"))
        introduced, fixed = row.get("introduced"), row.get("fixed")
        if introduced is not None and not is_version(ecosystem, introduced):
            failed("introduced is not a version of the advisory's ecosystem")
        if fixed is not None and not is_version(ecosystem, fixed):
            failed("fixed is not a version of the advisory's ecosystem")
        if introduced is not None and fixed is not None and \
                order(ecosystem, introduced) >= order(ecosystem, fixed):
            failed("introduced must be older than fixed")
        parsed.append({"introduced": introduced, "fixed": fixed})
    return parsed


def _advisory_body(raw) -> dict:
    body = _object(raw, ("advisory_id", "ecosystem", "package", "ranges", "severity",
                         "likelihood", "day"))
    ecosystem = _ecosystem(body)
    return {"advisory_id": _ident(body, "advisory_id"), "ecosystem": ecosystem,
            "package": _package(body), "ranges": _ranges_value(_field(body, "ranges"),
                                                               ecosystem),
            "severity": _number(body, "severity", 0, 100),
            "likelihood": _number(body, "likelihood", 0, 1000),
            "day": _number(body, "day", 0, None)}


def _exploited_body(raw) -> dict:
    body = _object(raw, ("day", "since"))
    day = _number(body, "day", 0, None)
    since = None if "since" not in body else _number(body, "since", 0, day)
    return {"day": day, "since": since}


def _amendment_body(raw, ecosystem: str) -> dict:
    """An amendment: `day` and at least one of `ranges` and `severity` (stage 4)."""
    body = _object(raw, ("day", "ranges", "severity"))
    if "ranges" not in body and "severity" not in body:
        failed("an amendment carries ranges or severity")
    return {"day": _number(body, "day", 0, None),
            "ranges": _ranges_value(body["ranges"], ecosystem)
            if "ranges" in body else None,
            "severity": _number(body, "severity", 0, 100) if "severity" in body else None}


def _withdrawal_body(raw) -> dict:
    body = _object(raw, ("day",))
    return {"day": _number(body, "day", 0, None)}


def _acceptance_body(raw) -> dict:
    body = _object(raw, ("deployment_id", "advisory_id", "until", "day"))
    parsed = {"deployment_id": _ident(body, "deployment_id"),
              "advisory_id": _ident(body, "advisory_id"),
              "until": _number(body, "until", 0, None),
              "day": _number(body, "day", 0, None)}
    if parsed["until"] < parsed["day"]:
        failed("until must be at least day")
    return parsed


def _scan_body(raw) -> dict:
    body = _object(raw, ("day", "packages"))
    packages, seen = [], set()
    for item in _list(body, "packages"):
        row = _object(item, ("ecosystem", "package", "version"))
        ecosystem = _ecosystem(row)
        package = _package(row)
        version = _version(row, ecosystem)
        key = key_of(ecosystem, package)
        if key in seen:
            failed("a package may be listed only once")
        seen.add(key)
        packages.append({"ecosystem": ecosystem, "package": package, "version": version})
    return {"day": _number(body, "day", 0, None), "packages": packages}


def _change_body(raw) -> dict:
    body = _object(raw, ("day", "criticality", "windows"))
    if "criticality" not in body and "windows" not in body:
        failed("a change carries criticality or windows")
    return {"day": _number(body, "day", 0, None),
            "criticality": _number(body, "criticality", 1, 5) if "criticality" in body else None,
            "windows": _windows(body) if "windows" in body else None}


def _plan_body(raw) -> dict:
    body = _object(raw, ("day", "slots"))
    return {"day": _number(body, "day", 0, None),
            "slots": _number(body, "slots", 0, 1000)}


def _tokens_body(raw) -> dict:
    body = _object(raw, ("token", "day", "role", "team_id"))
    if ("role" in body) == ("team_id" in body):
        failed("name exactly one of role and team_id")
    parsed = {"token": _text(body, "token"), "day": _number(body, "day", 0, None)}
    if "role" in body:
        if body["role"] not in ("feed", "scanner"):
            failed("role must be feed or scanner")
        parsed["role"] = body["role"]
    else:
        parsed["team_id"] = _ident(body, "team_id")
    return parsed


def _yank_body(raw) -> dict:
    body = _object(raw, ("ecosystem", "package", "version", "day"))
    ecosystem = _ecosystem(body)
    return {"ecosystem": ecosystem, "package": _package(body),
            "version": _version(body, ecosystem), "day": _number(body, "day", 0, None)}


def _freeze_body(raw) -> dict:
    body = _object(raw, ("deployment_id", "from", "until", "day"))
    parsed = {"deployment_id": _ident(body, "deployment_id"),
              "from": _number(body, "from", 0, None),
              "until": _number(body, "until", 0, None),
              "day": _number(body, "day", 0, None)}
    if parsed["from"] < parsed["day"]:
        failed("from must be at least day")
    if parsed["until"] < parsed["from"]:
        failed("until must be at least from")
    return parsed


# ---- state transfer (§13) --------------------------------------------------------

STATE_KEYS_2 = ("highest_day", "teams", "roles", "tokens", "issued", "deployments",
                "releases", "advisories", "plans", "exposures", "freezes", "idem")
STATE_KEYS_1 = ("highest_day", "teams", "roles", "tokens", "issued", "deployments",
                "releases", "advisories", "plans", "exposures", "idem")
STATE_KEYS_3 = STATE_KEYS_2 + ("settings", "scans", "floor")
STATE_KEYS_4 = ("highest_day", "seq", "floor", "teams", "roles", "tokens", "issued",
                "deployments", "releases", "advisories", "plans", "freezes",
                "acceptances", "idem", "settings", "scans", "marks")


def _checksum(state: dict) -> str:
    return hashlib.sha256(_canonical(state).encode("utf-8")).hexdigest()


def _legacy_fingerprints(raw, body: dict) -> tuple:
    """The fingerprints an earlier stage stored for the same wire request, if any.

    A stage-1 or stage-2 export keeps its idempotency records; the same wire body must still
    replay them here, although this service validates it into a slightly different shape. A
    request that names `requires` is this stage's own, so it has no earlier fingerprint.
    """
    if not isinstance(raw, dict) or "requires" in raw:
        return ()
    older = dict(body)
    older.pop("requires", None)
    out = [_canonical(older)]
    stage_1 = dict(older)
    stage_1.pop("ecosystem", None)
    if isinstance(body.get("packages"), list):
        packages = {}
        for one in body["packages"]:
            if one.get("ecosystem", "plain") != "plain":
                return tuple(out)
            packages[one["package"]] = one["version"]
        stage_1["packages"] = packages
    out.append(_canonical(stage_1))
    return tuple(out)


def _valid_state(state: dict) -> bool:
    """Whether `state` has the shape of this stage's export."""
    try:
        if not isinstance(state["highest_day"], int) or isinstance(state["highest_day"], bool):
            return False
        for name in ("seq", "floor"):
            if not isinstance(state[name], int) or isinstance(state[name], bool):
                return False
        for name in ("teams", "roles", "tokens", "deployments", "releases", "advisories",
                     "plans", "idem"):
            if not isinstance(state[name], dict):
                return False
        for name in ("issued", "freezes", "acceptances", "marks"):
            if not isinstance(state[name], list):
                return False
        for name in ("settings", "scans"):
            if not isinstance(state[name], dict):
                return False
        for rows in state["settings"].values():
            if not isinstance(rows, list) or not all(
                    isinstance(one, list) and len(one) == 4 and isinstance(one[0], int)
                    and isinstance(one[1], int) for one in rows):
                return False
        for rows in state["scans"].values():
            if not isinstance(rows, list) or not all(
                    isinstance(one, list) and len(one) == 3 and isinstance(one[1], int)
                    and isinstance(one[2], dict) for one in rows):
                return False
        for row in state["deployments"].values():
            if not isinstance(row, dict) or "deployment_id" not in row:
                return False
        for rows in state["releases"].values():
            if not isinstance(rows, list) or not all(
                    isinstance(one, dict) and isinstance(one.get("version"), str)
                    and isinstance(one.get("yanked"), bool)
                    and isinstance(one.get("requires", []), list) for one in rows):
                return False
        for row in state["advisories"].values():
            if not isinstance(row, dict) or not isinstance(row.get("revisions"), list) \
                    or not row["revisions"]:
                return False
            for one in row["revisions"]:
                if not isinstance(one, list) or len(one) != 4:
                    return False
        for plan in state["plans"].values():
            if not isinstance(plan, dict) or not isinstance(plan.get("upgrades"), list):
                return False
        for one in state["acceptances"]:
            if not isinstance(one, dict) or "from" not in one or "until" not in one:
                return False
        for one in state["marks"]:
            if not isinstance(one, list) or len(one) != 2:
                return False
    except (KeyError, TypeError, AttributeError):
        return False
    return True


def _import_body(raw) -> dict:
    """A document this service or an earlier stage's exported, as stage-4 state."""
    if not isinstance(raw, dict):
        failed("the body must be a JSON object")
    if raw.get("format") != FORMAT:
        failed("not a document this service produced")
    version = raw.get("version")
    if version not in (1, 2, 3, 4):
        failed("not a document this service produced")
    state, checksum = raw.get("state"), raw.get("checksum")
    if not isinstance(state, dict) or not isinstance(checksum, str):
        failed("not a document this service produced")
    if _checksum(state) != checksum:
        failed("not a document this service produced")
    keys = STATE_KEYS_1 if version == 1 else STATE_KEYS_2 if version == 2 else \
        STATE_KEYS_3 if version == 3 else STATE_KEYS_4
    for name in keys:
        if name not in state:
            failed("not a document this service produced")
    try:
        if version == 1:
            state = _from_stage_1(state)
        if version in (1, 2):
            state = _baseline(state)
        if version in (1, 2, 3):
            state = _to_stage_4(state)
    except (KeyError, TypeError, AttributeError, ValueError):
        failed("not a document this service produced")
    if not _valid_state(state):
        failed("not a document this service produced")
    return {"state": state}


def _to_stage_4(state: dict) -> dict:
    """An earlier stage's export as stage-4 state: its day-granular history becomes moments,
    its advisories were never amended or withdrawn, and it has no acceptances (stage 4)."""
    deployments = {name: {field: row[field] for field in
                          ("deployment_id", "team_id", "criticality", "windows")}
                   for name, row in state["deployments"].items()}
    scans = {name: [] for name in deployments}
    settings = {name: [] for name in deployments}
    freezes = []
    events = []
    for name, rows in state.get("scans", {}).items():
        for index, (day, packages) in enumerate(rows):
            events.append((day, 1, index, "scan", name, packages))
    for name, rows in state.get("settings", {}).items():
        for index, row in enumerate(rows):
            events.append((row[0], 2, index, "settings", name, row[1:]))
    for index, freeze in enumerate(state.get("freezes", ())):
        events.append((freeze["day"], 0, index, "freeze", freeze, None))
    for index, (advisory_id, advisory) in enumerate(state["advisories"].items()):
        events.append((advisory["published_day"], 3, index, "advisory", advisory_id,
                       advisory))
    events.sort(key=lambda one: (one[0], one[1], one[2]))
    seq = 0
    publications = {}
    for day, _, _, kind, target, payload in events:
        seq += 1
        if kind == "scan":
            scans.setdefault(target, []).append(
                [day, seq, {key: version for key, version in payload.items()}])
        elif kind == "settings":
            settings.setdefault(target, []).append(
                [day, seq, payload[0], list(payload[1])])
        elif kind == "freeze":
            freezes.append({**payload, "seq": seq})
        else:
            publications[target] = (day, seq)
    advisories = {}
    for advisory_id, advisory in state["advisories"].items():
        day, published = publications[advisory_id]
        advisories[advisory_id] = {
            "advisory_id": advisory_id, "ecosystem": advisory["ecosystem"],
            "package": advisory["package"], "likelihood": advisory["likelihood"],
            "published_day": day, "exploited_day": advisory["exploited_day"],
            "exploited_seq": 0, "amended_day": None, "withdrawn_day": None,
            "withdrawn": None,
            "revisions": [[day, published, [dict(one) for one in advisory["ranges"]],
                           advisory["severity"]]]}
    return {"highest_day": state["highest_day"], "seq": seq,
            "floor": state["highest_day"], "teams": state["teams"],
            "roles": state["roles"], "tokens": state["tokens"],
            "issued": state["issued"], "deployments": deployments,
            "releases": state["releases"], "advisories": advisories,
            "plans": state["plans"], "freezes": freezes, "acceptances": [],
            "idem": state["idem"], "settings": settings, "scans": scans,
            "marks": []}


def _baseline(state: dict) -> dict:
    """An earlier stage's export as stage-3 state: its releases require nothing, and the
    past is kept from the day the document records on (stage 3, Upgrades)."""
    highest = state["highest_day"]
    for rows in state["releases"].values():
        for record in rows:
            record.setdefault("requires", [])
    state["settings"] = {deployment_id: [[highest, row["criticality"], list(row["windows"])]]
                         for deployment_id, row in state["deployments"].items()}
    state["scans"] = {deployment_id: ([] if row["last_scan_day"] is None else
                                      [[row["last_scan_day"], dict(row["packages"])]])
                      for deployment_id, row in state["deployments"].items()}
    state["floor"] = highest
    state["idem"] = {caller: {key: {**record, "legacy": True}
                             for key, record in records.items()}
                     for caller, records in state["idem"].items()}
    return state


def _from_stage_1(state: dict) -> dict:
    """A stage-1 export as stage-2 state: every package in `plain` (stage 2, Upgrades)."""
    deployments = {}
    for deployment_id, row in state["deployments"].items():
        deployments[deployment_id] = {
            "deployment_id": row["deployment_id"], "team_id": row["team_id"],
            "criticality": row["criticality"], "windows": list(row["windows"]),
            "packages": {key_of("plain", package): version
                         for package, version in row["packages"].items()},
            "last_scan_day": row["last_scan_day"]}
    releases = {key_of("plain", package): [{"version": version, "day": 0, "yanked": False}
                                           for version in versions]
                for package, versions in state["releases"].items()}
    advisories = {advisory_id: {**row, "ecosystem": "plain"}
                  for advisory_id, row in state["advisories"].items()}
    plans = {day: {**plan, "upgrades": [{**upgrade, "ecosystem": "plain"}
                                       for upgrade in plan["upgrades"]]}
             for day, plan in state["plans"].items()}
    exposures = [{**row, "ecosystem": "plain"} for row in state["exposures"]]
    idem = {caller: {key: {**record, "legacy": True} for key, record in records.items()}
            for caller, records in state["idem"].items()}
    return {"highest_day": state["highest_day"], "teams": state["teams"],
            "roles": state["roles"], "tokens": state["tokens"],
            "issued": state["issued"], "deployments": deployments,
            "releases": releases, "advisories": advisories, "plans": plans,
            "exposures": exposures, "freezes": [], "idem": idem}


# ---- the API ---------------------------------------------------------------------

class Route:  # pylint: disable=too-few-public-methods
    """One endpoint: its method, its path pattern, who may call it, its handler."""

    def __init__(self, method: str, pattern: str, roles: tuple, handler: str):
        self.method, self.regex = method, re.compile(pattern)
        self.roles, self.handler = roles, handler


class Call:  # pylint: disable=too-few-public-methods
    """Everything one request carries."""

    def __init__(self, method, path, params, query, headers, raw, caller):
        self.method, self.path, self.params = method, path, params
        self.query, self.headers, self.raw, self.caller = query, headers, raw, caller


ROUTES = (
    Route("GET", r"/health", (), "health"),
    Route("GET", r"/dashboard", (), "dashboard"),
    Route("POST", r"/_test/reset", (), "reset"),
    Route("POST", r"/_test/import", (), "import_state"),
    Route("GET", r"/_test/export", (), "export_state"),
    Route("POST", r"/tokens", ("ops",), "tokens"),
    Route("POST", r"/releases", ("feed",), "release"),
    Route("POST", r"/yanks", ("feed",), "yank"),
    Route("POST", r"/advisories", ("feed",), "advisory"),
    Route("POST", r"/advisories/([^/]+)/exploited", ("feed",), "exploited"),
    Route("POST", r"/advisories/([^/]+)/amendments", ("feed",), "amendments"),
    Route("POST", r"/advisories/([^/]+)/withdrawal", ("feed",), "withdrawal"),
    Route("GET", r"/advisories/([^/]+)", ("ops",), "show_advisory"),
    Route("POST", r"/deployments/([^/]+)/scans", ("scanner",), "scan"),
    Route("GET", r"/deployments/([^/]+)", ("team", "ops"), "show_deployment"),
    Route("POST", r"/deployments/([^/]+)/changes", ("ops",), "change"),
    Route("POST", r"/freezes", ("team", "ops"), "freeze"),
    Route("POST", r"/acceptances", ("team", "ops"), "acceptance"),
    Route("GET", r"/exposures", ("team", "ops"), "exposures"),
    Route("POST", r"/plans", ("ops",), "plan"),
    Route("GET", r"/summary", ("ops",), "summary"),
)


class Api:
    """Routes a request, checks it in the order of §4 and answers it."""

    def __init__(self, store):
        self.store = store

    # ---- dispatch --------------------------------------------------------------

    def handle(self, method: str, path: str, query: dict, headers, raw: bytes):
        """The response to one request, as (status, body)."""
        for route in ROUTES:
            if route.method != method:
                continue
            found = route.regex.fullmatch(path)
            if found:
                caller = self._caller(headers, route.roles)
                return getattr(self, "_" + route.handler)(
                    Call(method, path, found.groups(), query, headers, raw, caller))
        raise Failure(404, "not_found", f"no endpoint {method} {path}")

    def _caller(self, headers, roles: tuple):
        """The caller, after the token and permission checks of §5."""
        if not roles:
            return None
        header = headers.get("Authorization") or ""
        scheme, _, token = header.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise Failure(401, "unauthenticated", "a bearer token is required")
        with self.store.lock:
            who = self.store.fleet.caller(token)
        if who is None:
            raise Failure(401, "unauthenticated", "unknown token")
        if who[0] not in roles:
            raise Failure(403, "forbidden", f"a {who[0]} may not make this call")
        return who

    def _deployment(self, call: Call) -> str:
        """The deployment id the path names, 404 to an unknown id or another team's (§4, §5)."""
        deployment_id = call.params[0]
        if not is_ident(deployment_id):
            raise Failure(404, "not_found", "no such deployment")
        with self.store.lock:
            deployment = self.store.fleet.deployments.get(deployment_id)
            if deployment is None or (call.caller[0] == "team" and
                                      deployment["team_id"] != call.caller[1]):
                raise Failure(404, "not_found", "no such deployment")
        return deployment_id

    def _known_advisory(self, call: Call) -> dict:
        """The advisory the path names, 404 when unknown (§4)."""
        advisory_id = call.params[0]
        if not is_ident(advisory_id):
            raise Failure(404, "not_found", "no such advisory")
        with self.store.lock:
            advisory = self.store.fleet.advisories.get(advisory_id)
        if advisory is None:
            raise Failure(404, "not_found", "no such advisory")
        return advisory

    # ---- the mutation path (§4, §12) --------------------------------------------

    def _mutation(self, call: Call, validate, execute, late: bool = False):
        """A request that changes state, checked and journaled with its key (§12)."""
        raw = _json(call.raw)
        body = validate(raw)
        key = call.headers.get("Idempotency-Key")
        if key is None or not 1 <= len(key) <= MAX_KEY:
            raise Failure(422, "validation_failed", "an Idempotency-Key of 1 to 200 characters "
                                                   "is required")
        fingerprint = _canonical(body)
        legacy = _legacy_fingerprints(raw, body)
        with self.store.lock:
            fleet = self.store.fleet
            done = fleet.idem.get(_caller_key(call.caller), {}).get(key)
            if done is not None:
                same_body = done["fingerprint"] == fingerprint or (
                    done.get("legacy") and done["fingerprint"] in legacy)
                if done["path"] != call.path or not same_body:
                    raise Failure(409, "idempotency_key_reuse",
                                  "this key already answered a different request")
                return done["status"], done["response"]
            lowest = max(fleet.highest_day - (LATE if late else 0), fleet.floor)
            if body["day"] < lowest:
                raise Failure(409, "stale_time", "day is below the highest accepted day")
            try:
                status, response, command = execute(body)
            except Failure as refusal:
                self.store.commit({"t": "idem", **self._idem(call, key, fingerprint,
                                                             refusal.status, refusal.body)})
                raise
            command["idem"] = self._idem(call, key, fingerprint, status, response)
            self.store.commit(command)
            return status, response

    def _idem(self, call: Call, key: str, fingerprint: str, status: int, response) -> dict:
        return {"caller": _caller_key(call.caller), "key": key, "path": call.path,
                "fingerprint": fingerprint, "status": status, "response": response}

    # ---- health, dashboard and state transfer -----------------------------------

    def _health(self, call: Call):
        return 200, {"status": "ok"}

    def _dashboard(self, call: Call):
        return 200, PAGE

    def _reset(self, call: Call):
        doc = _reset_body(_json(call.raw))
        self.store.commit({"t": "reset", "doc": doc})
        return 204, None

    def _export_state(self, call: Call):
        with self.store.lock:            # one consistent copy, even under load (§13)
            state = json.loads(json.dumps(self.store.fleet.dump()))
            return 200, {"format": FORMAT, "version": VERSION, "state": state,
                         "checksum": _checksum(state)}

    def _import_state(self, call: Call):
        body = _import_body(_json(call.raw))
        self.store.commit({"t": "import", "state": body["state"]})
        return 204, None

    # ---- callers and the feed ---------------------------------------------------

    def _tokens(self, call: Call):
        def execute(body):
            fleet = self.store.fleet
            if "team_id" in body:
                team_id = body["team_id"]
                if team_id not in fleet.teams:
                    raise Failure(404, "not_found", "no such team")
                target, answer = ["team", team_id], {"team_id": team_id, "day": body["day"]}
            else:
                target, answer = [body["role"]], {"role": body["role"], "day": body["day"]}
            if body["token"] in fleet.issued:
                raise Failure(409, "token_taken", "this token has been held before")
            return 200, {"token": answer}, {"t": "token", "target": target,
                                            "token": body["token"], "day": body["day"]}
        return self._mutation(call, _tokens_body, execute)

    def _release(self, call: Call):
        def execute(body):
            fleet = self.store.fleet
            key = key_of(body["ecosystem"], body["package"])
            if fleet.release_of(key, body["version"]) is not None:
                raise Failure(409, "already_released", "that version is already released")
            return 201, {"release": body}, {"t": "release", **body}
        return self._mutation(call, _release_body, execute)

    def _yank(self, call: Call):
        def execute(body):
            fleet = self.store.fleet
            key = key_of(body["ecosystem"], body["package"])
            record = fleet.release_of(key, body["version"])
            if record is None:
                raise Failure(409, "unknown_release", "that version has not been released")
            if record["yanked"]:
                raise Failure(409, "already_yanked", "that release is already yanked")
            answer = {"ecosystem": body["ecosystem"], "package": body["package"],
                      "version": record["version"], "day": body["day"]}
            return (200, {"yank": answer},
                    {"t": "yank", "ecosystem": body["ecosystem"],
                     "package": body["package"], "version": record["version"],
                     "day": body["day"]})
        return self._mutation(call, _yank_body, execute)

    def _advisory(self, call: Call):
        def execute(body):
            fleet = self.store.fleet
            if body["advisory_id"] in fleet.advisories:
                raise Failure(409, "already_exists", "that advisory already exists")
            row = {"advisory_id": body["advisory_id"], "ecosystem": body["ecosystem"],
                   "package": body["package"], "ranges": body["ranges"],
                   "severity": body["severity"], "likelihood": body["likelihood"],
                   "published_day": body["day"]}
            answer = {"advisory_id": row["advisory_id"], "ecosystem": row["ecosystem"],
                      "package": row["package"], "ranges": row["ranges"],
                      "severity": row["severity"], "likelihood": row["likelihood"],
                      "published_day": row["published_day"], "exploited_day": None,
                      "amended_day": None, "withdrawn_day": None}
            return (201, {"advisory": answer},
                    {"t": "advisory", "advisory": row, "day": body["day"]})
        return self._mutation(call, _advisory_body, execute)

    def _exploited(self, call: Call):
        advisory = self._known_advisory(call)

        def execute(body):
            fleet = self.store.fleet
            current = fleet.advisories[advisory["advisory_id"]]
            if current["withdrawn"] is not None:
                raise Failure(409, "withdrawn", "that advisory is withdrawn")
            if current["exploited_day"] is not None:
                raise Failure(409, "already_exploited", "that advisory is already flagged")
            if body["since"] is not None and body["since"] < current["published_day"]:
                raise Failure(409, "before_publication",
                              "since is earlier than the advisory's publication")
            exploited = body["day"] if body["since"] is None else body["since"]
            return (200, {"advisory": _advisory_view(fleet, current,
                                                      exploited_day=exploited)},
                    {"t": "exploited", "advisory_id": advisory["advisory_id"],
                     "day": body["day"], "exploited_day": exploited})
        return self._mutation(call, _exploited_body, execute)

    def _amendments(self, call: Call):
        advisory = self._known_advisory(call)
        ecosystem = advisory["ecosystem"]

        def execute(body):
            fleet = self.store.fleet
            current = fleet.advisories[advisory["advisory_id"]]
            if current["withdrawn"] is not None:
                raise Failure(409, "withdrawn", "that advisory is withdrawn")
            ranges, severity = fleet.current(current)
            if body["ranges"] is not None:
                ranges = body["ranges"]
            if body["severity"] is not None:
                severity = body["severity"]
            view = _advisory_view(fleet, current, ranges=ranges, severity=severity,
                                  amended_day=body["day"])
            return (200, {"advisory": view},
                    {"t": "amendment", "advisory_id": advisory["advisory_id"],
                     "day": body["day"], "ranges": body["ranges"],
                     "severity": body["severity"]})
        return self._mutation(call, lambda raw: _amendment_body(raw, ecosystem), execute)

    def _withdrawal(self, call: Call):
        advisory = self._known_advisory(call)

        def execute(body):
            fleet = self.store.fleet
            current = fleet.advisories[advisory["advisory_id"]]
            if current["withdrawn"] is not None:
                raise Failure(409, "withdrawn", "that advisory is withdrawn")
            view = _advisory_view(fleet, current, withdrawn_day=body["day"])
            return (200, {"advisory": view},
                    {"t": "withdrawal", "advisory_id": advisory["advisory_id"],
                     "day": body["day"]})
        return self._mutation(call, _withdrawal_body, execute)

    def _show_advisory(self, call: Call):
        advisory = self._known_advisory(call)
        with self.store.lock:
            return 200, {"advisory": _advisory_view(self.store.fleet, advisory)}

    # ---- deployments ------------------------------------------------------------

    def _scan(self, call: Call):
        deployment_id = self._deployment(call)

        def execute(body):
            fleet = self.store.fleet
            deployment = fleet.deployments.get(deployment_id)
            if deployment is None:
                raise Failure(404, "not_found", "no such deployment")
            for one in body["packages"]:
                key = key_of(one["ecosystem"], one["package"])
                if fleet.release_of(key, one["version"]) is None:
                    raise Failure(409, "unknown_release",
                                  f"{one['ecosystem']} {one['package']} {one['version']} "
                                  "has not been released")
            running = {key_of(one["ecosystem"], one["package"]): one["version"]
                       for one in body["packages"]}
            last = max([body["day"]] + [one[0] for one in
                                         fleet.scans.get(deployment_id, ())])
            view = {"deployment_id": deployment["deployment_id"],
                    "team_id": deployment["team_id"],
                    "criticality": deployment["criticality"],
                    "windows": list(deployment["windows"]), "packages": running,
                    "last_scan_day": last}
            return (200, {"deployment": _deployment_view(fleet, view, packages=running)},
                    {"t": "scan", "deployment_id": deployment_id,
                     "day": body["day"], "packages": body["packages"]})
        return self._mutation(call, _scan_body, execute, late=True)

    def _change(self, call: Call):
        deployment_id = self._deployment(call)

        def execute(body):
            deployment = self.store.fleet.deployments.get(deployment_id)
            if deployment is None:
                raise Failure(404, "not_found", "no such deployment")
            return (200, {"deployment": _deployment_view(self.store.fleet, deployment, body)},
                    {"t": "change", "deployment_id": deployment_id,
                     "day": body["day"], "criticality": body["criticality"],
                     "windows": body["windows"]})
        return self._mutation(call, _change_body, execute)

    def _show_deployment(self, call: Call):
        deployment_id = self._deployment(call)
        with self.store.lock:
            fleet = self.store.fleet
            day = _as_of(fleet, call.query)
            deployment = fleet.deployments[deployment_id]
            if day is None:
                return 200, {"deployment": _deployment_view(fleet, deployment)}
            return 200, {"deployment": _deployment_at(fleet, deployment, day)}

    def _freeze(self, call: Call):
        def execute(body):
            fleet = self.store.fleet
            deployment = fleet.deployments.get(body["deployment_id"])
            if deployment is None or (call.caller[0] == "team" and
                                      deployment["team_id"] != call.caller[1]):
                raise Failure(404, "not_found", "no such deployment")
            answer = {name: body[name] for name in ("deployment_id", "from", "until", "day")}
            return 201, {"freeze": answer}, {"t": "freeze", **answer}
        return self._mutation(call, _freeze_body, execute)

    def _acceptance(self, call: Call):
        def execute(body):
            fleet = self.store.fleet
            deployment = fleet.deployments.get(body["deployment_id"])
            if deployment is None or (call.caller[0] == "team" and
                                      deployment["team_id"] != call.caller[1]):
                raise Failure(404, "not_found", "no such deployment")
            if not fleet.exposed_now(body["deployment_id"], body["advisory_id"]):
                raise Failure(409, "not_exposed",
                              "the deployment is not exposed to that advisory")
            answer = {"deployment_id": body["deployment_id"],
                      "advisory_id": body["advisory_id"], "from": body["day"],
                      "until": body["until"]}
            return (201, {"acceptance": answer},
                    {"t": "acceptance", "deployment_id": body["deployment_id"],
                     "advisory_id": body["advisory_id"], "until": body["until"],
                     "day": body["day"]})
        return self._mutation(call, _acceptance_body, execute)

    # ---- exposures, plans, summary ----------------------------------------------

    def _exposures(self, call: Call):
        limit = call.query.get("limit", "100")
        if not re.fullmatch(r"[0-9]{1,9}", limit) or not 1 <= int(limit) <= 500:
            failed("limit must be an integer from 1 to 500")
        limit = int(limit)
        after = call.query.get("after")
        cursor = None
        if after is not None:
            parts = after.split("/")
            if len(parts) != 2 or not all(is_ident(one) for one in parts):
                failed("after must be two ids joined by /")
            cursor = (parts[0], parts[1])     # §9 orders by the pair, not by "id/id"
        with self.store.lock:
            fleet = self.store.fleet
            day, known = _read(fleet, call.query)
            cutoff = fleet.cutoff(known) if known is not None else None
            ecosystem = call.query.get("ecosystem")
            if ecosystem is not None and ecosystem not in ECOSYSTEMS:
                failed(f"ecosystem must be one of {', '.join(ECOSYSTEMS)}")
            wanted = call.query.get("deployment_id")
            if wanted is not None:
                deployment = fleet.deployments.get(wanted)
                if deployment is None or (call.caller[0] == "team" and
                                          deployment["team_id"] != call.caller[1]):
                    raise Failure(404, "not_found", "no such deployment")
            rows = []
            for record, version, via in _rows_at(fleet, day, cutoff):
                deployment = fleet.deployments[record["deployment_id"]]
                if call.caller[0] == "team" and deployment["team_id"] != call.caller[1]:
                    continue
                if wanted is not None and record["deployment_id"] != wanted:
                    continue
                advisory = fleet.advisories[record["advisory_id"]]
                if ecosystem is not None and advisory["ecosystem"] != ecosystem:
                    continue
                rows.append((record, version, via))
            rows.sort(key=lambda one: _pair(one[0]))
            if cursor is not None:
                rows = [one for one in rows if _pair(one[0]) > cursor]
            page, more = rows[:limit], len(rows) > limit
            return 200, {"exposures": [_exposure_view(fleet, record, day, cutoff,
                                                      version, via)
                                       for record, version, via in page],
                         "has_more": more}

    def _plan(self, call: Call):
        def execute(body):
            fleet = self.store.fleet
            if str(body["day"]) in fleet.plans:
                raise Failure(409, "already_planned", "that day already has a plan")
            upgrades = fleet.plan_for(body["day"], body["slots"])
            return (201, {"plan": {"day": body["day"], "slots": body["slots"],
                                   "upgrades": upgrades}},
                    {"t": "plan", "day": body["day"], "slots": body["slots"],
                     "upgrades": upgrades})
        return self._mutation(call, _plan_body, execute)

    def _summary(self, call: Call):
        with self.store.lock:
            fleet = self.store.fleet
            day, known = _read(fleet, call.query)
            cutoff = fleet.cutoff(known) if known is not None else None
            rows = _rows_at(fleet, day, cutoff)
            views = [_exposure_view(fleet, record, day, cutoff, version, via)
                     for record, version, via in rows]
            return 200, {"day": day, "open_exposures": len(views),
                         "overdue": sum(1 for one in views if one["overdue"]),
                         "exploited_open": sum(1 for one in views if one["exploited"]),
                         "risk": sum(fleet.weight(record, day, cutoff)
                                     for record, _, _ in rows)}


# ---- what a record looks like on the wire ----------------------------------------

def _caller_key(caller) -> str:
    """The name a caller's idempotency keys are scoped to (§12): its role or its team."""
    return caller[0] if caller[0] != "team" else "team:" + caller[1]


def _advisory_view(fleet, advisory: dict, **overrides) -> dict:
    """An advisory as the feed and ops see it, with stage 4's revision fields."""
    ranges, severity = fleet.current(advisory)
    view = {"advisory_id": advisory["advisory_id"], "ecosystem": advisory["ecosystem"],
            "package": advisory["package"], "ranges": ranges, "severity": severity,
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
            "amended_day": advisory["amended_day"],
            "withdrawn_day": advisory["withdrawn_day"]}
    view.update(overrides)
    return view


def _deployment_view(fleet, deployment: dict, changed: dict | None = None,
                     packages: dict | None = None) -> dict:
    """A deployment as §8 shows it, after the change in `changed` when given."""
    criticality = deployment["criticality"]
    windows = deployment["windows"]
    if changed is not None:
        criticality = changed.get("criticality") or criticality
        windows = changed.get("windows") or windows
    running = fleet.running_now(deployment["deployment_id"]) if packages is None else packages
    # A scan's answer carries the day of that scan; a deployment read carries its highest.
    last = deployment["last_scan_day"] if "last_scan_day" in deployment else \
        fleet.last_scan_day(deployment["deployment_id"])
    return {"deployment_id": deployment["deployment_id"], "team_id": deployment["team_id"],
            "criticality": criticality, "windows": list(windows),
            "packages": [{"ecosystem": key.partition("/")[0],
                          "package": key.partition("/")[2], "version": released}
                         for key, released in sorted(running.items())],
            "last_scan_day": last}


def _pair(exposure: dict) -> tuple[str, str]:
    """An exposure's place in the list of §9: its deployment id, then its advisory id."""
    return (exposure["deployment_id"], exposure["advisory_id"])


def _as_of(fleet, query: dict) -> int | None:
    """The `as_of` day of a read (stage 3, Reading the past), or None."""
    text = query.get("as_of")
    if text is None:
        return None
    if not re.fullmatch(r"[0-9]{1,9}", text):
        failed("as_of must be a day")
    day = int(text)
    if day < fleet.floor or day > fleet.highest_day:
        failed(f"as_of must be a day from {fleet.floor} to {fleet.highest_day}")
    return day


def _read(fleet, query: dict) -> tuple[int, int | None]:
    """The day a read shows and the `known` day it shows it as known at (stage 4)."""
    day = _as_of(fleet, query)
    if "known" not in query:
        return (fleet.highest_day if day is None else day), None
    if day is None:
        failed("known must be given with as_of")
    text = query["known"]
    if not re.fullmatch(r"[0-9]{1,9}", text):
        failed("known must be a day")
    known = int(text)
    if known < day or known > fleet.highest_day:
        failed(f"known must be a day from as_of to {fleet.highest_day}")
    return day, known


def _rows_at(fleet, day: int, cutoff: int | None = None) -> list[tuple[dict, str, list]]:
    """The open exposures at the end of `day`, with the version and `via` they had then."""
    rows = []
    for deployment_id in sorted(fleet.deployments):
        running = fleet.running_at(deployment_id, day, cutoff)
        via = fleet.tops(running)
        for record in fleet.history(deployment_id, cutoff):
            if record["opened_day"] <= day and (record["closed_day"] is None
                                                or record["closed_day"] > day):
                advisory = fleet.advisories[record["advisory_id"]]
                key = key_of(advisory["ecosystem"], advisory["package"])
                rows.append((record, running.get(key, ""), via.get(key, [])))
    return rows


def _deployment_at(fleet, deployment: dict, day: int) -> dict:
    """A deployment as it stood at the end of `day` (stage 3, Reading the past)."""
    deployment_id = deployment["deployment_id"]
    criticality, windows = fleet.settings_at(deployment_id, day)
    running = fleet.running_at(deployment_id, day)
    return {"deployment_id": deployment_id, "team_id": deployment["team_id"],
            "criticality": criticality, "windows": list(windows),
            "packages": [{"ecosystem": key.partition("/")[0],
                          "package": key.partition("/")[2], "version": released}
                         for key, released in sorted(running.items())],
            "last_scan_day": fleet.last_scan_day(deployment_id, day)}


def _exposure_view(fleet, record: dict, day: int, cutoff: int | None, version: str,
                   via: list) -> dict:
    """An exposure as §9 shows it on `day`, with stage 4's read-time fields."""
    advisory_id = record["advisory_id"]
    advisory = fleet.advisories[advisory_id]
    severity = fleet.severity_on(advisory_id, day, cutoff)
    due = fix_by(record["opened_day"], severity)
    until = fleet.accepted_until(record["deployment_id"], advisory_id, day, cutoff)
    return {"deployment_id": record["deployment_id"], "advisory_id": advisory_id,
            "ecosystem": advisory["ecosystem"], "package": advisory["package"],
            "version": version, "via": list(via), "opened_day": record["opened_day"],
            "fix_by": due, "exploited": fleet.exploited_at(advisory_id, day, cutoff),
            "overdue": day > due and until is None, "accepted_until": until}
