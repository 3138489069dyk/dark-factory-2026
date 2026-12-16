"""A self-check of the stage-1 service against the spec, over HTTP, with no dependencies.

    python3 tests/smoke.py                       # starts its own copy on a free port
    python3 tests/smoke.py --base-url http://127.0.0.1:8080

With `--base-url` the restart and export/import checks are skipped, because they need the
process (and a state folder) to control. Exit status is 0 only when every check passes.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CHECKS = []


def check(fn):
    """Register a check."""
    CHECKS.append(fn)
    return fn


# ---- the client ------------------------------------------------------------------

class Client:
    """One connection, reused; a request is (status, body)."""

    def __init__(self, port: int):
        self.port = port
        self.connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)

    def call(self, method: str, path: str, body=None, token=None, key=None, params=None):
        """Send one request and return (status, parsed body or None)."""
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        if params:
            path += "?" + "&".join(f"{k}={v}" for k, v in params.items())
        for attempt in range(2):
            try:
                self.connection.request(method, path, body=data, headers=headers)
                response = self.connection.getresponse()
                raw = response.read()
                break
            except (http.client.HTTPException, ConnectionError):
                if attempt:
                    raise
                self.connection.close()
                self.connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        return response.status, (json.loads(raw) if raw else None)

    def close(self):
        """Close the connection."""
        self.connection.close()


def expect(condition, message):
    """Assert with a readable message."""
    if not condition:
        raise AssertionError(message)


def status_of(got, want, what):
    """Assert a status and return the body."""
    expect(got[0] == want, f"{what}: expected {want}, got {got[0]} {got[1]}")
    return got[1]


def code_of(got, status, code, what):
    """Assert a status and an error code."""
    expect(got[0] == status and (got[1] or {}).get("error", {}).get("code") == code,
           f"{what}: expected {status} {code}, got {got[0]} {got[1]}")


FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
FLEET = {"teams": [{"team_id": "t1", "token": "team-token-t1"},
                   {"team_id": "t2", "token": "team-token-t2"}],
         "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                          "windows": [0]},
                         {"deployment_id": "d2", "team_id": "t2", "criticality": 5,
                          "windows": [0, 3]},
                         {"deployment_id": "d3", "team_id": "t1", "criticality": 1,
                          "windows": [0, 1, 2, 3, 4, 5, 6]}],
         "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
KEYS = iter(f"smoke-{n}" for n in range(1, 100000))


def fresh(client, fleet=None):
    """Reset to `fleet` and return a client per caller."""
    status_of(client.call("POST", "/_test/reset", fleet or FLEET), 204, "reset")
    return client


def key():
    """A fresh idempotency key."""
    return next(KEYS)


# ---- checks ----------------------------------------------------------------------

@check
def health_and_errors(client):
    """health, the error envelope, and unknown endpoints."""
    expect(status_of(client.call("GET", "/health"), 200, "health") == {"status": "ok"},
           "health body")
    got = client.call("GET", "/nothing")
    expect(got[0] == 404 and got[1]["error"]["code"] == "not_found", f"unknown route {got}")


@check
def reset_validation(client):
    """reset takes the fleet and refuses a malformed one without changing state."""
    status_of(client.call("POST", "/_test/reset", FLEET), 204, "reset")
    bad = [
        {"teams": [], "deployments": [], "feed_token": "f"},
        {**FLEET, "extra": 1},
        {**FLEET, "feed_token": ""},
        {**FLEET, "deployments": [{"deployment_id": "d1", "team_id": "t9",
                                   "criticality": 3, "windows": [0]}]},
        {**FLEET, "deployments": [{"deployment_id": "d1", "team_id": "t1",
                                   "criticality": 6, "windows": [0]}]},
        {**FLEET, "deployments": [{"deployment_id": "d1", "team_id": "t1",
                                   "criticality": 3, "windows": []}]},
        {**FLEET, "deployments": [{"deployment_id": "d1", "team_id": "t1",
                                   "criticality": 3, "windows": [0, 0]}]},
        {**FLEET, "teams": [{"team_id": "t1", "token": "x"}, {"team_id": "t1", "token": "y"}]},
    ]
    for body in bad:
        code_of(client.call("POST", "/_test/reset", body), 422, "validation_failed", str(body))
    expect(status_of(client.call("GET", "/deployments/d1", token=OPS), 200,
                     "state unchanged")["deployment"]["deployment_id"] == "d1", "kept fleet")


@check
def auth_order(client):
    """401 for no token, 403 for the wrong caller, 404 for another team's deployment."""
    fresh(client)
    code_of(client.call("GET", "/deployments/d1"), 401, "unauthenticated", "no token")
    code_of(client.call("GET", "/deployments/d1", token="nope"), 401, "unauthenticated",
            "unknown token")
    code_of(client.call("GET", "/summary", token=FEED), 403, "forbidden", "feed may not read")
    code_of(client.call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                        token=OPS, key=key()), 403, "forbidden", "ops may not release")
    status_of(client.call("GET", "/deployments/d1", token="team-token-t1"), 200, "own")
    code_of(client.call("GET", "/deployments/d1", token="team-token-t2"), 404, "not_found",
            "another team's")
    code_of(client.call("POST", "/deployments/d1/scans", {"day": 0, "packages": []},
                        token=OPS, key=key()), 403, "forbidden", "ops may not scan")
    code_of(client.call("GET", "/advisories/A1", token="team-token-t1"), 403, "forbidden",
            "a team may not read advisories")


@check
def releases(client):
    """releases: 201, 409 on a repeat, and the version and package rules."""
    fresh(client)
    body = {"package": "libz", "version": "1.2.0", "day": 0}
    status_of(client.call("POST", "/releases", body, token=FEED, key=key()), 201, "release")
    code_of(client.call("POST", "/releases", body, token=FEED, key=key()), 409,
            "already_released", "repeat release")
    for version in ("1.2", "1.2.0.0", "01.2.0", "1.02.0", "1.2.0 ", "a.b.c", "1234567890.0.0"):
        code_of(client.call("POST", "/releases", {"package": "libz", "version": version,
                                                  "day": 0}, token=FEED, key=key()),
                422, "validation_failed", f"version {version!r}")
    for package in ("Libz", "-libz", "lib_z", "", "a" * 65):
        code_of(client.call("POST", "/releases", {"package": package, "version": "1.0.0",
                                                  "day": 0}, token=FEED, key=key()),
                422, "validation_failed", f"package {package!r}")
    status_of(client.call("POST", "/releases", {"package": "a" * 64, "version": "0.0.0",
                                                "day": 0}, token=FEED, key=key()), 201,
              "longest package name")


@check
def advisories(client):
    """advisories: shape, bounds, range order, repeats, and the exploited flag."""
    fresh(client)
    advisory = {"advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 75, "likelihood": 120, "day": 3}
    got = status_of(client.call("POST", "/advisories", advisory, token=FEED, key=key()), 201,
                    "advisory")["advisory"]
    expect(got == {"advisory_id": "A1", "package": "libz",
                   "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                   "severity": 75, "likelihood": 120, "published_day": 3,
                   "exploited_day": None}, f"advisory echo {got}")
    code_of(client.call("POST", "/advisories", advisory, token=FEED, key=key()), 409,
            "already_exists", "repeat advisory")
    for change in ({"ranges": []}, {"ranges": [{}] * 11},
                   {"ranges": [{"introduced": "1.2.0", "fixed": "1.0.0"}]},
                   {"ranges": [{"introduced": None, "fixed": None, "x": 1}]},
                   {"severity": 101}, {"severity": -1}, {"likelihood": 1001},
                   {"ranges": [{"introduced": "1.0", "fixed": None}]},
                   {"advisory_id": "bad id"}):
        code_of(client.call("POST", "/advisories", {**advisory, **change}, token=FEED,
                            key=key()), 422, "validation_failed", f"advisory {change}")
    got = status_of(client.call("POST", "/advisories/A1/exploited", {"day": 9}, token=FEED,
                                key=key()), 200, "exploited")["advisory"]
    expect(got["exploited_day"] == 9, f"exploited_day {got}")
    code_of(client.call("POST", "/advisories/A1/exploited", {"day": 10}, token=FEED,
                        key=key()), 409, "already_exploited", "repeat flag")
    code_of(client.call("GET", "/advisories/A9", token=OPS), 404, "not_found", "unknown id")


@check
def scans_and_exposures(client):
    """scans replace what runs; exposures open, close and re-open as a new exposure."""
    fresh(client)
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        client.call("POST", "/releases", {"package": "libz", "version": version, "day": 0},
                    token=FEED, key=key())
    client.call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                                        "severity": 95, "likelihood": 100, "day": 0},
                token=FEED, key=key())
    got = status_of(client.call("GET", "/deployments/d1", token=OPS), 200, "deployment")
    expect(got["deployment"]["last_scan_day"] is None, f"no scan yet {got}")
    status_of(client.call("POST", "/deployments/d1/scans",
                          {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]},
                          token=SCANNER, key=key()), 200, "scan")
    shown = status_of(client.call("GET", "/exposures", token=OPS), 200, "exposures")
    expect(shown["has_more"] is False and len(shown["exposures"]) == 1, f"one open {shown}")
    row = shown["exposures"][0]
    expect((row["opened_day"], row["fix_by"]) == (2, 9), f"fix_by band 90 {row}")
    status_of(client.call("POST", "/deployments/d1/scans",
                          {"day": 4, "packages": [{"package": "libz", "version": "1.2.0"}]},
                          token=SCANNER, key=key()), 200, "scan")
    expect(status_of(client.call("GET", "/exposures", token=OPS), 200, "closed")["exposures"]
           == [], "closed on scan")
    status_of(client.call("POST", "/deployments/d1/scans",
                          {"day": 6, "packages": [{"package": "libz", "version": "1.0.0"}]},
                          token=SCANNER, key=key()), 200, "scan")
    row = status_of(client.call("GET", "/exposures", token=OPS), 200, "reopened")[
        "exposures"][0]
    expect((row["opened_day"], row["fix_by"]) == (6, 13), f"a new exposure {row}")
    code_of(client.call("POST", "/deployments/d1/scans",
                        {"day": 7, "packages": [{"package": "libz", "version": "1.0.0"},
                                                {"package": "libz", "version": "1.1.0"}]},
                        token=SCANNER, key=key()), 422, "validation_failed", "duplicate")
    code_of(client.call("POST", "/deployments/d1/scans",
                        {"day": 7, "packages": [{"package": "libq", "version": "1.0.0"}]},
                        token=SCANNER, key=key()), 409, "unknown_release", "unreleased")
    status_of(client.call("POST", "/deployments/d1/scans", {"day": 7, "packages": []},
                          token=SCANNER, key=key()), 200, "empty scan")
    expect(status_of(client.call("GET", "/exposures", token=OPS), 200, "empty")["exposures"]
           == [], "empty scan runs nothing")


@check
def exposure_by_publication_and_bands(client):
    """publication opens an exposure over an existing scan; the fix-by bands are exact."""
    for severity, days in ((100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90),
                           (39, 180), (0, 180)):
        fresh(client)
        for version in ("1.0.0", "2.0.0"):
            client.call("POST", "/releases", {"package": "libz", "version": version, "day": 0},
                        token=FEED, key=key())
        client.call("POST", "/deployments/d1/scans",
                    {"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    token=SCANNER, key=key())
        expect(status_of(client.call("GET", "/exposures", token=OPS), 200, "none")[
            "exposures"] == [], "no advisory yet")
        client.call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                            "ranges": [{"introduced": "1.0.0",
                                                        "fixed": "2.0.0"}],
                                            "severity": severity, "likelihood": 0, "day": 7},
                    token=FEED, key=key())
        row = status_of(client.call("GET", "/exposures", token=OPS), 200, "opened")[
            "exposures"][0]
        expect((row["opened_day"], row["fix_by"]) == (7, 7 + days),
               f"severity {severity}: {row}")


@check
def exposure_pages(client):
    """ordering, limit, after, has_more, the 404s and 422s of the query."""
    fresh(client, {**FLEET, "deployments": [
        {"deployment_id": f"d{n}", "team_id": "t1" if n % 2 else "t2", "criticality": 2,
         "windows": [0]} for n in range(1, 8)]})
    for version in ("1.0.0", "2.0.0"):
        client.call("POST", "/releases", {"package": "libz", "version": version, "day": 0},
                    token=FEED, key=key())
    for advisory_id in ("A2", "A1", "A3"):
        client.call("POST", "/advisories", {"advisory_id": advisory_id, "package": "libz",
                                            "ranges": [{"introduced": "1.0.0",
                                                        "fixed": "2.0.0"}],
                                            "severity": 50, "likelihood": 0, "day": 0},
                    token=FEED, key=key())
    for n in range(1, 8):
        client.call("POST", f"/deployments/d{n}/scans",
                    {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    token=SCANNER, key=key())
    page = status_of(client.call("GET", "/exposures", token=OPS), 200, "all")
    expect([(r["deployment_id"], r["advisory_id"]) for r in page["exposures"]][:3] ==
           [("d1", "A1"), ("d1", "A2"), ("d1", "A3")], f"order {page['exposures'][:3]}")
    expect(len(page["exposures"]) == 21 and page["has_more"] is False, "21 rows")
    page = status_of(client.call("GET", "/exposures", token=OPS,
                                 params={"limit": 5}), 200, "limit")
    expect(len(page["exposures"]) == 5 and page["has_more"] is True, f"limit 5 {page}")
    seen, after = 0, None
    while True:
        params = {"limit": 4}
        if after:
            params["after"] = after
        page = status_of(client.call("GET", "/exposures", token=OPS, params=params), 200,
                         "paged")
        seen += len(page["exposures"])
        if not page["has_more"]:
            break
        after = f"{page['exposures'][-1]['deployment_id']}/{page['exposures'][-1]['advisory_id']}"
    expect(seen == 21, f"paging saw {seen}")
    page = status_of(client.call("GET", "/exposures", token="team-token-t1"), 200, "team")
    expect(all(r["deployment_id"] in ("d1", "d3", "d5", "d7") for r in page["exposures"]),
           "team scope")
    status_of(client.call("GET", "/exposures", token=OPS, params={"deployment_id": "d1"}),
              200, "filtered")
    code_of(client.call("GET", "/exposures", token=OPS, params={"deployment_id": "d9"}),
            404, "not_found", "unknown filter")
    code_of(client.call("GET", "/exposures", token="team-token-t1",
                        params={"deployment_id": "d2"}), 404, "not_found", "another team's")
    for bad in ({"limit": 0}, {"limit": 501}, {"limit": "x"}, {"after": "d1"},
                {"after": "d1/"}, {"after": "d1/A1/x"}, {"after": "/"}):
        code_of(client.call("GET", "/exposures", token=OPS, params=bad), 422,
                "validation_failed", f"query {bad}")


@check
def cursor_order(client):
    """the after cursor follows list order, not "id/id" order, when one id extends another."""
    fresh(client, {**FLEET, "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
        {"deployment_id": "d1-x", "team_id": "t1", "criticality": 3, "windows": [0]},
        {"deployment_id": "d1.2", "team_id": "t1", "criticality": 3, "windows": [0]}]})
    for version in ("1.0.0", "2.0.0"):
        client.call("POST", "/releases", {"package": "libz", "version": version, "day": 0},
                    token=FEED, key=key())
    client.call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                        "severity": 50, "likelihood": 0, "day": 0},
                token=FEED, key=key())
    for deployment_id in ("d1", "d1-x", "d1.2"):
        client.call("POST", f"/deployments/{deployment_id}/scans",
                    {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    token=SCANNER, key=key())
    order = [r["deployment_id"] for r in status_of(
        client.call("GET", "/exposures", token=OPS), 200, "list")["exposures"]]
    expect(order == ["d1", "d1-x", "d1.2"], f"list order {order}")
    for after, want in (("d1/A1", ["d1-x", "d1.2"]), ("d1-x/A1", ["d1.2"]),
                        ("d1.2/A1", [])):
        got = [r["deployment_id"] for r in status_of(
            client.call("GET", "/exposures", token=OPS, params={"after": after}), 200,
            f"after {after}")["exposures"]]
        expect(got == want, f"after {after}: expected {want}, got {got}")
    pages, after = [], None
    while True:
        params = {"limit": 1, **({"after": after} if after else {})}
        page = status_of(client.call("GET", "/exposures", token=OPS, params=params), 200,
                         "paged")
        pages += [r["deployment_id"] for r in page["exposures"]]
        if not page["has_more"]:
            break
        after = f"{page['exposures'][-1]['deployment_id']}/{page['exposures'][-1]['advisory_id']}"
    expect(pages == ["d1", "d1-x", "d1.2"], f"paging lost a row: {pages}")


@check
def plans_and_rules(client):
    """a plan's rules 3 and 4, one plan per day, slots 0, and that running never changes."""
    fresh(client)
    for version in ("1.0.0", "1.5.0", "1.9.0", "2.0.0"):
        client.call("POST", "/releases", {"package": "libz", "version": version, "day": 0},
                    token=FEED, key=key())
    client.call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                        "severity": 80, "likelihood": 0, "day": 0},
                token=FEED, key=key())
    client.call("POST", "/deployments/d1/scans",
                {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                token=SCANNER, key=key())
    plan = status_of(client.call("POST", "/plans", {"day": 7, "slots": 3}, token=OPS,
                                 key=key()), 201, "plan")["plan"]
    expect(plan["upgrades"] == [{"deployment_id": "d1", "package": "libz",
                                 "version": "2.0.0"}], f"plan {plan}")
    code_of(client.call("POST", "/plans", {"day": 7, "slots": 3}, token=OPS, key=key()), 409,
            "already_planned", "second plan")
    expect(status_of(client.call("GET", "/deployments/d1", token=OPS), 200, "unchanged")[
        "deployment"]["packages"] == [{"package": "libz", "version": "1.0.0"}],
        "a plan changes nothing that runs")
    empty = status_of(client.call("POST", "/plans", {"day": 8, "slots": 0}, token=OPS,
                                  key=key()), 201, "slots 0")["plan"]
    expect(empty["upgrades"] == [], f"slots 0 {empty}")
    code_of(client.call("POST", "/plans", {"day": 9, "slots": 1001}, token=OPS, key=key()),
            422, "validation_failed", "slots range")
    status_of(client.call("POST", "/deployments/d1/changes",
                          {"day": 9, "windows": [3]}, token=OPS, key=key()), 200, "windows")
    expect(status_of(client.call("POST", "/plans", {"day": 11, "slots": 3}, token=OPS,
                                 key=key()), 201, "outside windows")["plan"]["upgrades"] == [],
           "a deployment outside its windows is not planned")


@check
def changes_and_weights(client):
    """a change moves the weights from its day, and leaves an open fix-by day alone."""
    fresh(client)
    for version in ("1.0.0", "2.0.0"):
        client.call("POST", "/releases", {"package": "libz", "version": version, "day": 0},
                    token=FEED, key=key())
    client.call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                        "severity": 75, "likelihood": 0, "day": 0},
                token=FEED, key=key())
    client.call("POST", "/deployments/d1/scans",
                {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                token=SCANNER, key=key())
    expect(status_of(client.call("GET", "/summary", token=OPS), 200, "summary")["risk"] ==
           3 * 75, "weight before the change")
    status_of(client.call("POST", "/deployments/d1/changes",
                          {"day": 2, "criticality": 5}, token=OPS, key=key()), 200, "change")
    expect(status_of(client.call("GET", "/summary", token=OPS), 200, "summary")["risk"] ==
           5 * 75, "weight after the change")
    expect(status_of(client.call("GET", "/exposures", token=OPS), 200, "exposure")[
        "exposures"][0]["fix_by"] == 31, "fix_by unchanged by a change")
    code_of(client.call("POST", "/deployments/d1/changes", {"day": 3}, token=OPS, key=key()),
            422, "validation_failed", "an empty change")


@check
def summary_and_overdue(client):
    """summary counts the open exposures, the overdue ones, the exploited ones and the risk."""
    fresh(client)
    for version in ("1.0.0", "2.0.0"):
        client.call("POST", "/releases", {"package": "libz", "version": version, "day": 0},
                    token=FEED, key=key())
    client.call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                        "severity": 95, "likelihood": 0, "day": 0},
                token=FEED, key=key())
    client.call("POST", "/deployments/d1/scans",
                {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                token=SCANNER, key=key())
    client.call("POST", "/deployments/d3/scans",
                {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                token=SCANNER, key=key())
    summary = status_of(client.call("GET", "/summary", token=OPS), 200, "summary")
    expect(summary == {"day": 0, "open_exposures": 2, "overdue": 0, "exploited_open": 0,
                       "risk": (3 + 1) * 95}, f"summary {summary}")
    client.call("POST", "/advisories/A1/exploited", {"day": 1}, token=FEED, key=key())
    summary = status_of(client.call("GET", "/summary", token=OPS), 200, "exploited")
    expect(summary == {"day": 1, "open_exposures": 2, "overdue": 0, "exploited_open": 2,
                       "risk": (3 + 1) * 95 * 10}, f"exploited summary {summary}")
    client.call("POST", "/deployments/d2/scans", {"day": 8, "packages": []}, token=SCANNER,
                key=key())
    summary = status_of(client.call("GET", "/summary", token=OPS), 200, "overdue")
    expect(summary["overdue"] == 2 and summary["risk"] == (3 + 1) * 95 * 10 * 5,
           f"overdue summary {summary}")
    code_of(client.call("GET", "/summary", token="team-token-t1"), 403, "forbidden", "team")


@check
def tokens(client):
    """a new token replaces the old one and is never echoed; a held token is refused."""
    fresh(client)
    got = status_of(client.call("POST", "/tokens", {"role": "feed", "token": "feed-2",
                                                    "day": 0}, token=OPS, key=key()),
                    200, "feed token")
    expect(got == {"token": {"role": "feed", "day": 0}}, f"answer {got}")
    code_of(client.call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                        token=FEED, key=key()), 401, "unauthenticated", "old token")
    status_of(client.call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                          token="feed-2", key=key()), 201, "new token")
    got = status_of(client.call("POST", "/tokens", {"team_id": "t1", "token": "team-token-1b",
                                                    "day": 0}, token=OPS, key=key()),
                    200, "team token")
    expect(got == {"token": {"team_id": "t1", "day": 0}}, f"team answer {got}")
    code_of(client.call("POST", "/tokens", {"team_id": "t1", "token": FEED, "day": 0},
                        token=OPS, key=key()), 409, "token_taken", "a held token")
    code_of(client.call("POST", "/tokens", {"team_id": "t9", "token": "brand-new", "day": 0},
                        token=OPS, key=key()), 404, "not_found", "unknown team")
    code_of(client.call("POST", "/tokens", {"team_id": "t1", "role": "feed",
                                            "token": "both", "day": 0}, token=OPS, key=key()),
            422, "validation_failed", "both designators")
    code_of(client.call("POST", "/tokens", {"role": "ops", "token": "ops-2", "day": 0},
                        token=OPS, key=key()), 422, "validation_failed", "role ops")
    code_of(client.call("POST", "/tokens", {"token": "x", "day": 0}, token=OPS, key=key()),
            422, "validation_failed", "no designator")


@check
def stale_time(client):
    """a lower day is refused and changes nothing; only 200/201 raise the water mark."""
    fresh(client)
    status_of(client.call("POST", "/releases", {"package": "libz", "version": "1.0.0",
                                                "day": 10}, token=FEED, key=key()), 201, "day 10")
    code_of(client.call("POST", "/releases", {"package": "libz", "version": "1.1.0",
                                              "day": 9}, token=FEED, key=key()), 409,
            "stale_time", "day 9")
    status_of(client.call("GET", "/deployments/d1", token=OPS), 200, "read")
    code_of(client.call("POST", "/deployments/d1/scans", {"day": 5, "packages": []},
                        token=SCANNER, key=key()), 409, "stale_time", "scan day 5")
    code_of(client.call("POST", "/releases", {"package": "libz", "version": "9.9.9", "day": 9},
                        token=FEED, key=key()), 409, "stale_time", "refused changes nothing")
    expect(status_of(client.call("POST", "/deployments/d1/scans", {"day": 10, "packages": []},
                                 token=SCANNER, key=key()), 200, "an equal day") is not None,
           "an equal day is not stale")
    status_of(client.call("POST", "/deployments/d1/scans", {"day": 10, "packages": []},
                          token=SCANNER, key=key()), 200, "an equal day is accepted")
    expect(status_of(client.call("GET", "/summary", token=OPS), 200, "summary")["day"] == 10,
           "summary day")
    status_of(client.call("POST", "/releases", {"package": "libz", "version": "2.0.0",
                                                "day": 11}, token=FEED, key=key()), 201,
              "day 11")


@check
def idempotency(client):
    """a key replays its answer, including a refusal, and reuse is refused."""
    fresh(client)
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    first = client.call("POST", "/releases", body, token=FEED, key="K1")
    expect(status_of(first, 201, "first") == {"release": body}, f"first {first}")
    expect(client.call("POST", "/releases", body, token=FEED, key="K1") == first, "replay")
    code_of(client.call("POST", "/releases", {**body, "version": "1.0.1"}, token=FEED,
                        key="K1"), 409, "idempotency_key_reuse", "different body")
    code_of(client.call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                                "ranges": [{"introduced": None,
                                                            "fixed": None}],
                                                "severity": 1, "likelihood": 1, "day": 0},
                        token=FEED, key="K1"), 409, "idempotency_key_reuse", "different path")
    code_of(client.call("POST", "/releases", body, token=FEED), 422, "validation_failed",
            "no key")
    code_of(client.call("POST", "/releases", body, token=FEED, key="k" * 201), 422,
            "validation_failed", "a long key")
    status_of(client.call("POST", "/releases", {**body, "version": "1.9.9"}, token=FEED,
                          key="k" * 200), 201, "200 characters is enough")
    accepted = client.call("POST", "/releases", {"package": "libz", "version": "1.2.0",
                                                 "day": 5}, token=FEED, key="K4")
    status_of(accepted, 201, "day 5")
    stale = client.call("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 0},
                        token=FEED, key="K3")
    code_of(stale, 409, "stale_time", "a stale release")
    expect(client.call("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 0},
                       token=FEED, key="K3") == stale, "the stale refusal is stored")
    client.call("POST", "/releases", {"package": "libz", "version": "1.5.0", "day": 6},
                token=FEED, key=key())
    expect(client.call("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 5},
                       token=FEED, key="K4") == accepted,
           "a repeat is recognised before stale_time")
    client.call("POST", "/tokens", {"role": "feed", "token": "feed-3", "day": 6}, token=OPS,
                key=key())
    expect(client.call("POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 5},
                       token="feed-3", key="K4") == accepted, "keys survive a new token")
    code_of(client.call("POST", "/releases", {"package": "libz", "version": "1.4.0", "day": 6},
                        token=FEED, key=key()), 401, "unauthenticated", "the old token")


@check
def state_transfer(client):
    """export then import restores the same service."""
    fresh(client)
    for version in ("1.0.0", "2.0.0"):
        client.call("POST", "/releases", {"package": "libz", "version": version, "day": 0},
                    token=FEED, key=key())
    client.call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                        "severity": 75, "likelihood": 0, "day": 0},
                token=FEED, key=key())
    client.call("POST", "/deployments/d1/scans",
                {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                token=SCANNER, key=key())
    client.call("POST", "/plans", {"day": 7, "slots": 2}, token=OPS, key=key())
    before = status_of(client.call("GET", "/_test/export"), 200, "export")
    status_of(client.call("POST", "/_test/reset", FLEET), 204, "wipe")
    expect(status_of(client.call("GET", "/exposures", token=OPS), 200, "wiped")["exposures"]
           == [], "the wipe worked")
    status_of(client.call("POST", "/_test/import", before), 204, "import")
    expect(status_of(client.call("GET", "/_test/export"), 200, "again") == before, "round trip")
    expect(status_of(client.call("GET", "/exposures", token=OPS), 200, "exposures")
           ["exposures"][0]["opened_day"] == 1, "exposures restored")
    expect(client.call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1},
                       token=FEED, key=key())[0] == 409, "idempotency restored")
    for foreign in ({}, {"format": "other", "version": 1, "state": {}, "checksum": "x"},
                    {**before, "checksum": "0" * 64}, [1, 2]):
        code_of(client.call("POST", "/_test/import", foreign), 422, "validation_failed",
                f"foreign {str(foreign)[:40]}")
    expect(status_of(client.call("GET", "/_test/export"), 200, "unchanged") == before,
           "a refused import changes nothing")


# ---- checks that need the process ------------------------------------------------

def restart_check(port: int, folder: str, command: list[str]):
    """SIGKILL the service, start it again, and see that every answer still holds."""
    client = Client(port)
    fresh(client)
    for version in ("1.0.0", "2.0.0"):
        client.call("POST", "/releases", {"package": "libz", "version": version, "day": 0},
                    token=FEED, key=key())
    client.call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                        "severity": 75, "likelihood": 0, "day": 2},
                token=FEED, key=key())
    client.call("POST", "/deployments/d1/scans",
                {"day": 3, "packages": [{"package": "libz", "version": "1.0.0"}]},
                token=SCANNER, key=key())
    client.call("POST", "/plans", {"day": 7, "slots": 2}, token=OPS, key=key())
    replay = client.call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                         token=FEED, key="K1")
    expect(replay[0] == 409, f"a stored refusal before the kill {replay}")
    before = client.call("GET", "/_test/export")
    status_of(before, 200, "export before the kill")
    client.close()
    os.kill(int(open(os.path.join(folder, "pid")).read()), signal.SIGKILL)
    time.sleep(0.5)
    process = subprocess.Popen(command, cwd=ROOT, env={**os.environ, "PORT": str(port),
                                                       "STATE_DIR": folder},
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    wait_healthy(port)
    client = Client(port)
    expect(client.call("GET", "/_test/export") == before, "the same state after a kill")
    expect(client.call("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0},
                       token=FEED, key="K1") == replay, "a refusal survives a kill")
    expect(status_of(client.call("GET", "/exposures", token=OPS), 200, "exposure")[
        "exposures"][0]["fix_by"] == 33, "the exposure survives a kill")
    client.close()
    process.terminate()
    process.wait(timeout=10)


def wait_healthy(port: int, timeout: float = 60.0):
    """Wait for /health, as the grader does."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            client = Client(port)
            if client.call("GET", "/health")[0] == 200:
                client.close()
                return
            client.close()
        except OSError:
            pass
        time.sleep(0.05)
    raise AssertionError("the service did not become healthy")


def concurrency_check(port: int):
    """50 requests in flight at once, each inside the spec's second."""
    client = Client(port)
    fresh(client)
    for version in ("1.0.0", "2.0.0"):
        client.call("POST", "/releases", {"package": "libz", "version": version, "day": 0},
                    token=FEED, key=key())
    client.call("POST", "/advisories", {"advisory_id": "A1", "package": "libz",
                                        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                        "severity": 75, "likelihood": 0, "day": 0},
                token=FEED, key=key())
    for deployment_id in ("d1", "d2", "d3"):
        client.call("POST", f"/deployments/{deployment_id}/scans",
                    {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    token=SCANNER, key=key())
    client.close()
    results = []

    def worker(index: int):
        one = Client(port)
        started = time.monotonic()
        try:
            got = one.call("GET", "/exposures", token=OPS, params={"limit": 500})
        finally:
            one.close()
        results.append((got[0], time.monotonic() - started, len(got[1]["exposures"])))

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(50)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    expect(len(results) == 50, f"{len(results)} answers")
    expect(all(status == 200 and rows == 3 for status, _, rows in results), "50 reads")
    slowest = max(one[1] for one in results)
    expect(slowest < 1.0, f"slowest read {slowest:.3f}s")


def free_port() -> int:
    """A free localhost port."""
    with socket.socket() as one:
        one.bind(("127.0.0.1", 0))
        return one.getsockname()[1]


def main() -> int:
    """Run every check; print one line each."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=None)
    options = parser.parse_args()
    folder = tempfile.mkdtemp(prefix="exposure-smoke-")
    if options.base_url:
        port = int(options.base_url.rsplit(":", 1)[1])
        process = None
    else:
        port = free_port()
        command = [sys.executable, "-m", "app"]
        process = subprocess.Popen(command, cwd=ROOT,
                                   env={**os.environ, "PORT": str(port), "STATE_DIR": folder},
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        open(os.path.join(folder, "pid"), "w").write(str(process.pid))
        wait_healthy(port)
    failures = 0
    try:
        for one in CHECKS:
            client = Client(port)
            try:
                one(client)
                print(f"PASS {one.__name__}: {(one.__doc__ or '').strip()}")
            except AssertionError as failure:
                failures += 1
                print(f"FAIL {one.__name__}: {failure}")
            finally:
                client.close()
        client = Client(port)
        try:
            concurrency_check(port)
            print("PASS concurrency_check: 50 requests in flight")
        except AssertionError as failure:
            failures += 1
            print(f"FAIL concurrency_check: {failure}")
        finally:
            client.close()
        if process is not None:
            try:
                restart_check(port, folder, [sys.executable, "-m", "app"])
                print("PASS restart_check: a SIGKILL loses no answer")
            except AssertionError as failure:
                failures += 1
                print(f"FAIL restart_check: {failure}")
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
    print(f"\n{'FAILED' if failures else 'OK'}: {len(CHECKS) + 1 + (process is not None)} "
          f"checks, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
