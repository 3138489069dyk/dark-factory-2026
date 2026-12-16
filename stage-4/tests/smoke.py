"""A small self-check for the stage-4 service, over HTTP.

    python3 tests/smoke.py --base-url http://127.0.0.1:8080

Without `--base-url` it starts its own copy on a free port. It is a wiring check, not the
spec: the shipped sample suites and the graded checks are the contract.
"""
from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import time
import uuid

import httpx

FEED, SCANNER, OPS = "smoke-feed", "smoke-scanner", "smoke-ops"
FLEET = {
    "teams": [{"team_id": "t1", "token": "smoke-team-1"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [0]},
    ],
    "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
}


def key() -> str:
    return uuid.uuid4().hex


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def start(folder: str, port: int) -> subprocess.Popen:
    env = {**os.environ, "PORT": str(port), "STATE_DIR": folder}
    process = subprocess.Popen([sys.executable, "-m", "app"], env=env)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            if httpx.get(f"http://127.0.0.1:{port}/health", timeout=1).status_code == 200:
                return process
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    process.kill()
    raise SystemExit("the service did not answer /health")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url")
    args = parser.parse_args()
    process = None
    if args.base_url:
        base = args.base_url.rstrip("/")
    else:
        port = free_port()
        process = start("/tmp/exposure-smoke-state", port)
        base = f"http://127.0.0.1:{port}"
    client = httpx.Client(base_url=base, timeout=5)
    failures = []

    def check(name, got, want):
        if got != want:
            failures.append(f"{name}: {got!r} != {want!r}")

    def post(path, token, body, want):
        resp = client.post(path, json=body,
                           headers={"Authorization": f"Bearer {token}",
                                    "Idempotency-Key": key()})
        check(f"POST {path} status", resp.status_code, want)
        return resp.json() if resp.content else None

    try:
        check("reset", client.post("/_test/reset", json=FLEET).status_code, 204)
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            post("/releases", FEED, {"ecosystem": "wren", "package": "libz",
                                     "version": version, "day": 0}, 201)
        post("/advisories", FEED, {"advisory_id": "A1", "ecosystem": "wren",
                                   "package": "libz",
                                   "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                                   "severity": 75, "likelihood": 100, "day": 0}, 201)
        post("/deployments/d1/scans", SCANNER, {"day": 0, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, 200)
        listed = client.get("/exposures", headers={"Authorization": f"Bearer {OPS}"},
                            params={"ecosystem": "wren"}).json()
        check("ecosystem filter", [row["ecosystem"] for row in listed["exposures"]], ["wren"])
        post("/yanks", FEED, {"ecosystem": "wren", "package": "libz",
                              "version": "1.1.0", "day": 0}, 200)
        plan = post("/plans", OPS, {"day": 0, "slots": 1}, 201)["plan"]
        check("yank is skipped", [(one["deployment_id"], one["version"])
                                  for one in plan["upgrades"]], [("d1", "1.2.0")])
        post("/freezes", "smoke-team-1", {"deployment_id": "d1", "from": 7,
                                          "until": 8, "day": 0}, 201)
        frozen = post("/plans", OPS, {"day": 7, "slots": 1}, 201)["plan"]
        check("frozen deployment is not planned", frozen["upgrades"], [])
        check("summary day", client.get("/summary", headers={
            "Authorization": f"Bearer {OPS}"}).json()["day"], 7)
        # stage 3: requirements, `via` and reading the past
        post("/releases", FEED, {"ecosystem": "wren", "package": "liba",
                                 "version": "1.0.0", "day": 7,
                                 "requires": [{"package": "libq", "range": {
                                     "introduced": "1.0.0", "fixed": "2.0.0"}}]}, 201)
        for version in ("1.0.0", "1.1.0", "2.0.0"):
            post("/releases", FEED, {"ecosystem": "wren", "package": "libq",
                                     "version": version, "day": 7}, 201)
        post("/advisories", FEED, {"advisory_id": "A2", "ecosystem": "wren",
                                   "package": "libq",
                                   "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                                   "severity": 60, "likelihood": 100, "day": 7}, 201)
        post("/deployments/d2/scans", SCANNER, {"day": 7, "packages": [
            {"ecosystem": "wren", "package": "liba", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libq", "version": "1.0.0"}]}, 200)
        listed = client.get("/exposures", headers={"Authorization": f"Bearer {OPS}"},
                            params={"deployment_id": "d2"}).json()["exposures"]
        check("via names the top-level package",
              [(one["package"], one["via"]) for one in listed], [("libq", ["liba"])])
        post("/deployments/d1/scans", SCANNER, {"day": 7, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.2.0"}]}, 200)
        plan = post("/plans", OPS, {"day": 14, "slots": 1}, 201)["plan"]
        check("the requirement is kept",
              [(one["deployment_id"], one["package"], one["version"])
               for one in plan["upgrades"]], [("d2", "libq", "1.1.0")])
        past = client.get("/exposures", headers={"Authorization": f"Bearer {OPS}"},
                          params={"as_of": 7, "deployment_id": "d2"}).json()
        check("as_of shows the version then",
              [(one["package"], one["version"], one["via"])
               for one in past["exposures"]], [("libq", "1.0.0", ["liba"])])
        check("as_of summary day", client.get("/summary", headers={
            "Authorization": f"Bearer {OPS}"}, params={"as_of": 7}).json()["day"], 7)
        # stage 4: revisions, late scans, known, accepted risk
        post("/advisories", FEED, {"advisory_id": "A3", "ecosystem": "wren",
                                   "package": "libq",
                                   "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                                   "severity": 50, "likelihood": 100, "day": 14}, 201)
        flagged = post("/advisories/A3/exploited", FEED, {"day": 15, "since": 14}, 200)
        check("since sets exploited_day", flagged["advisory"]["exploited_day"], 14)
        amended = post("/advisories/A3/amendments", FEED, {"day": 16, "severity": 30}, 200)
        check("amendment keeps ranges and sets amended_day",
              (amended["advisory"]["amended_day"], amended["advisory"]["severity"],
               amended["advisory"]["ranges"]), (16, 30, [{"introduced": None,
                                                          "fixed": "1.1.0"}]))
        post("/deployments/d2/scans", SCANNER, {"day": 16, "packages": [
            {"ecosystem": "wren", "package": "liba", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libq", "version": "1.0.0"}]}, 200)
        late = post("/deployments/d2/scans", SCANNER, {"day": 9, "packages": [
            {"ecosystem": "wren", "package": "liba", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libq", "version": "1.1.0"}]}, 200)
        check("a late scan does not lower last_scan_day",
              late["deployment"]["last_scan_day"], 16)
        params = {"as_of": 9, "deployment_id": "d2", "known": 9}
        before = client.get("/exposures", headers={"Authorization": f"Bearer {OPS}"},
                            params=params).json()["exposures"]
        check("known shows day 9 before the late scan",
              [one["advisory_id"] for one in before], ["A2"])
        params["known"] = 16
        after = client.get("/exposures", headers={"Authorization": f"Bearer {OPS}"},
                           params=params).json()["exposures"]
        check("known shows day 9 after the late scan", after, [])
        for advisory_id in ("A2", "A3"):
            post("/acceptances", "smoke-team-1", {
                "deployment_id": "d2", "advisory_id": advisory_id,
                "until": 30, "day": 16}, 201)
        listed = client.get("/exposures", headers={"Authorization": f"Bearer {OPS}"},
                            params={"deployment_id": "d2"}).json()["exposures"]
        check("accepted_until on every record",
              sorted(one["accepted_until"] for one in listed), [30, 30])
        check("accepted risk weighs nothing", client.get("/summary", headers={
            "Authorization": f"Bearer {OPS}"}).json()["risk"], 0)
        plan = post("/plans", OPS, {"day": 16, "slots": 1}, 201)["plan"]
        check("a plan leaves accepted exposures off", plan["upgrades"], [])
        withdrawn = post("/advisories/A3/withdrawal", FEED, {"day": 17}, 200)
        check("withdrawal sets withdrawn_day", withdrawn["advisory"]["withdrawn_day"], 17)
        check("a withdrawn advisory exposes nothing",
              [one["advisory_id"] for one in client.get(
                  "/exposures", headers={"Authorization": f"Bearer {OPS}"},
                  params={"deployment_id": "d2"}).json()["exposures"]], ["A2"])
        page = client.get("/dashboard")
        check("dashboard status", page.status_code, 200)
        check("dashboard testids",
              all(f'data-testid="{name}"' in page.text for name in
                  ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
                   "summary-day", "exposures-ecosystem", "exposures")), True)
        document = client.get("/_test/export",
                              headers={"Authorization": f"Bearer {OPS}"}).json()
        check("export version", document["version"], 4)
        check("import", client.post("/_test/import", json=document).status_code, 204)
    finally:
        client.close()
        if process is not None:
            process.kill()
            process.wait()

    if failures:
        print("FAIL")
        for one in failures:
            print(" -", one)
        raise SystemExit(1)
    print("PASS: stage-4 smoke")


if __name__ == "__main__":
    main()
