"""The HTTP API: validation, the check order of spec §4, and one handler per endpoint."""
from __future__ import annotations

import hashlib
import json
import re

from .versions import fix_by, is_ident, is_package, is_version, version

MAX_KEY = 200                  # §12
FORMAT = "exposure-state"      # §13, this service's own export format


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


def _version(body: dict, name: str = "version") -> str:
    value = _field(body, name)
    if not is_version(value):
        failed(f"{name} is not a version")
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
    body = _object(raw, ("package", "version", "day"))
    return {"package": _package(body), "version": _version(body),
            "day": _number(body, "day", 0, None)}


def _advisory_body(raw) -> dict:
    body = _object(raw, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
    ranges = _list(body, "ranges")
    if not 1 <= len(ranges) <= 10:
        failed("ranges holds 1 to 10 ranges")
    parsed = []
    for item in ranges:
        row = _object(item, ("introduced", "fixed"))
        introduced = row.get("introduced")
        fixed = row.get("fixed")
        if introduced is not None and not is_version(introduced):
            failed("introduced is not a version")
        if fixed is not None and not is_version(fixed):
            failed("fixed is not a version")
        if introduced is not None and fixed is not None and version(introduced) >= version(fixed):
            failed("introduced must be older than fixed")
        parsed.append({"introduced": introduced, "fixed": fixed})
    return {"advisory_id": _ident(body, "advisory_id"), "package": _package(body),
            "ranges": parsed, "severity": _number(body, "severity", 0, 100),
            "likelihood": _number(body, "likelihood", 0, 1000),
            "day": _number(body, "day", 0, None)}


def _exploited_body(raw) -> dict:
    body = _object(raw, ("day",))
    return {"day": _number(body, "day", 0, None)}


def _scan_body(raw) -> dict:
    body = _object(raw, ("day", "packages"))
    packages = {}
    for item in _list(body, "packages"):
        row = _object(item, ("package", "version"))
        package, released = _package(row), _version(row)
        if package in packages:
            failed("a package may be listed only once")
        packages[package] = released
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


def _import_body(raw) -> dict:
    if not isinstance(raw, dict):
        failed("the body must be a JSON object")
    if raw.get("format") != FORMAT or raw.get("version") != 1:
        failed("not a document this service produced")
    state, checksum = raw.get("state"), raw.get("checksum")
    if not isinstance(state, dict) or not isinstance(checksum, str):
        failed("not a document this service produced")
    if _checksum(state) != checksum:
        failed("not a document this service produced")
    for name in ("highest_day", "teams", "roles", "tokens", "issued", "deployments",
                 "releases", "advisories", "plans", "exposures", "idem"):
        if name not in state:
            failed("not a document this service produced")
    return {"state": state}


def _checksum(state: dict) -> str:
    return hashlib.sha256(_canonical(state).encode("utf-8")).hexdigest()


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
    Route("POST", r"/_test/reset", (), "reset"),
    Route("POST", r"/_test/import", (), "import_state"),
    Route("GET", r"/_test/export", (), "export_state"),
    Route("POST", r"/tokens", ("ops",), "tokens"),
    Route("POST", r"/releases", ("feed",), "release"),
    Route("POST", r"/advisories", ("feed",), "advisory"),
    Route("POST", r"/advisories/([^/]+)/exploited", ("feed",), "exploited"),
    Route("GET", r"/advisories/([^/]+)", ("ops",), "show_advisory"),
    Route("POST", r"/deployments/([^/]+)/scans", ("scanner",), "scan"),
    Route("GET", r"/deployments/([^/]+)", ("team", "ops"), "show_deployment"),
    Route("POST", r"/deployments/([^/]+)/changes", ("ops",), "change"),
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

    def _mutation(self, call: Call, validate, execute):
        """A request that changes state, checked and journaled with its key (§12)."""
        body = validate(_json(call.raw))
        key = call.headers.get("Idempotency-Key")
        if key is None or not 1 <= len(key) <= MAX_KEY:
            raise Failure(422, "validation_failed", "an Idempotency-Key of 1 to 200 characters "
                                                   "is required")
        fingerprint = _canonical(body)
        with self.store.lock:
            fleet = self.store.fleet
            done = fleet.idem.get(_caller_key(call.caller), {}).get(key)
            if done is not None:
                if done["path"] != call.path or done["fingerprint"] != fingerprint:
                    raise Failure(409, "idempotency_key_reuse",
                                  "this key already answered a different request")
                return done["status"], done["response"]
            if body["day"] < fleet.highest_day:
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

    # ---- health and state transfer ----------------------------------------------

    def _health(self, call: Call):
        return 200, {"status": "ok"}

    def _reset(self, call: Call):
        doc = _reset_body(_json(call.raw))
        self.store.commit({"t": "reset", "doc": doc})
        return 204, None

    def _export_state(self, call: Call):
        with self.store.lock:            # one consistent copy, even under load (§13)
            state = json.loads(json.dumps(self.store.fleet.dump()))
            return 200, {"format": FORMAT, "version": 1, "state": state,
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
            if body["version"] in fleet.releases.get(body["package"], ()):
                raise Failure(409, "already_released", "that version is already released")
            return 201, {"release": body}, {"t": "release", "package": body["package"],
                                            "version": body["version"], "day": body["day"]}
        return self._mutation(call, _release_body, execute)

    def _advisory(self, call: Call):
        def execute(body):
            fleet = self.store.fleet
            if body["advisory_id"] in fleet.advisories:
                raise Failure(409, "already_exists", "that advisory already exists")
            advisory = {"advisory_id": body["advisory_id"], "package": body["package"],
                        "ranges": body["ranges"], "severity": body["severity"],
                        "likelihood": body["likelihood"], "published_day": body["day"],
                        "exploited_day": None}
            return 201, {"advisory": advisory}, {"t": "advisory", "advisory": advisory}
        return self._mutation(call, _advisory_body, execute)

    def _exploited(self, call: Call):
        advisory = self._known_advisory(call)

        def execute(body):
            fleet = self.store.fleet
            current = fleet.advisories[advisory["advisory_id"]]
            if current["exploited_day"] is not None:
                raise Failure(409, "already_exploited", "that advisory is already flagged")
            return (200, {"advisory": {**current, "exploited_day": body["day"]}},
                    {"t": "exploited", "advisory_id": advisory["advisory_id"],
                     "day": body["day"]})
        return self._mutation(call, _exploited_body, execute)

    def _show_advisory(self, call: Call):
        advisory = self._known_advisory(call)
        return 200, {"advisory": advisory}

    # ---- deployments ------------------------------------------------------------

    def _scan(self, call: Call):
        deployment_id = self._deployment(call)

        def execute(body):
            fleet = self.store.fleet
            deployment = fleet.deployments.get(deployment_id)
            if deployment is None:
                raise Failure(404, "not_found", "no such deployment")
            for package, released in body["packages"].items():
                if released not in fleet.releases.get(package, ()):
                    raise Failure(409, "unknown_release",
                                  f"{package} {released} has not been released")
            view = {**deployment, "packages": dict(body["packages"]),
                    "last_scan_day": body["day"]}
            return (200, {"deployment": _deployment_view(view)},
                    {"t": "scan", "deployment_id": deployment_id,
                     "day": body["day"], "packages": body["packages"]})
        return self._mutation(call, _scan_body, execute)

    def _change(self, call: Call):
        deployment_id = self._deployment(call)

        def execute(body):
            deployment = self.store.fleet.deployments.get(deployment_id)
            if deployment is None:
                raise Failure(404, "not_found", "no such deployment")
            return (200, {"deployment": _deployment_view(deployment, body)},
                    {"t": "change", "deployment_id": deployment_id,
                     "day": body["day"], "criticality": body["criticality"],
                     "windows": body["windows"]})
        return self._mutation(call, _change_body, execute)

    def _show_deployment(self, call: Call):
        deployment_id = self._deployment(call)
        with self.store.lock:
            return 200, {"deployment": _deployment_view(
                self.store.fleet.deployments[deployment_id])}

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
        wanted = call.query.get("deployment_id")
        with self.store.lock:
            fleet = self.store.fleet
            day = fleet.highest_day
            if wanted is not None:
                deployment = fleet.deployments.get(wanted)
                if deployment is None or (call.caller[0] == "team" and
                                          deployment["team_id"] != call.caller[1]):
                    raise Failure(404, "not_found", "no such deployment")
            rows = []
            for exposure in fleet.open_exposures():
                deployment = fleet.deployments[exposure["deployment_id"]]
                if call.caller[0] == "team" and deployment["team_id"] != call.caller[1]:
                    continue
                if wanted is not None and exposure["deployment_id"] != wanted:
                    continue
                rows.append(exposure)
            rows.sort(key=_pair)
            if cursor is not None:
                rows = [one for one in rows if _pair(one) > cursor]
            page, more = rows[:limit], len(rows) > limit
            return 200, {"exposures": [_exposure_view(fleet, one, day) for one in page],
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
            day = fleet.highest_day
            open_now = fleet.open_exposures()
            shown = [_exposure_view(fleet, one, day) for one in open_now]
            return 200, {"day": day, "open_exposures": len(shown),
                         "overdue": sum(one["overdue"] for one in shown),
                         "exploited_open": sum(one["exploited"] for one in shown),
                         "risk": sum(fleet.weight(one, day) for one in open_now)}


# ---- what a record looks like on the wire ----------------------------------------

def _caller_key(caller) -> str:
    """The name a caller's idempotency keys are scoped to (§12): its role or its team."""
    return caller[0] if caller[0] != "team" else "team:" + caller[1]


def _deployment_view(deployment: dict, changed: dict | None = None) -> dict:
    """A deployment as §8 shows it, after the change in `changed` when given."""
    criticality = deployment["criticality"]
    windows = deployment["windows"]
    if changed is not None:
        criticality = changed.get("criticality") or criticality
        windows = changed.get("windows") or windows
    return {"deployment_id": deployment["deployment_id"], "team_id": deployment["team_id"],
            "criticality": criticality, "windows": list(windows),
            "packages": [{"package": package, "version": released}
                         for package, released in sorted(deployment["packages"].items())],
            "last_scan_day": deployment["last_scan_day"]}


def _pair(exposure: dict) -> tuple[str, str]:
    """An exposure's place in the list of §9: its deployment id, then its advisory id."""
    return (exposure["deployment_id"], exposure["advisory_id"])


def _exposure_view(fleet, exposure: dict, day: int) -> dict:
    """An exposure as §9 shows it on `day`."""
    advisory = fleet.advisories[exposure["advisory_id"]]
    return {"deployment_id": exposure["deployment_id"],
            "advisory_id": exposure["advisory_id"], "package": exposure["package"],
            "version": exposure["version"], "opened_day": exposure["opened_day"],
            "fix_by": exposure["fix_by"],
            "exploited": advisory["exploited_day"] is not None,
            "overdue": day > exposure["fix_by"]}
