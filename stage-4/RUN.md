# Stage 4 — Exposure service (revisions, late scans and accepted risk)

Python 3.12, standard library only: nothing is installed at run time and the process opens
no outbound connection. State is a journal under `STATE_DIR` (`/data` in the image), so it
survives a restart of the container, including a kill. The stage-1, stage-2 and stage-3
requirements still apply: their sample suites pass against this service, and
`POST /_test/import` accepts the exports of all three earlier stages.

## Build and start (one command)

```sh
docker build -t exposure-stage-4 . && docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-4
```

The service listens on `$PORT` (default 8080). `GET /health` answers
`200 {"status": "ok"}` once it is ready, which takes about a second. Keep the container's
`/data` volume to keep state across a restart:

```sh
docker build -t exposure-stage-4 . && docker run -d --name exposure -p 8080:8080 \
  -e PORT=8080 -v exposure-data:/data exposure-stage-4
```

## Run it natively (no Docker)

From this folder:

```sh
PORT=8080 STATE_DIR=/tmp/exposure-state python3 -m app
```

`STATE_DIR` defaults to `/data`; use a writable folder when running outside the image.
Kill the process with `SIGKILL` and start it again on the same `STATE_DIR` to see that every
answer it already gave still holds.

## What stage 4 adds

- `POST /advisories/{id}/amendments` changes an advisory's `ranges` and/or `severity` from
  its `day` on; `POST /advisories/{id}/withdrawal` stops it exposing anything. Every
  advisory record carries `amended_day` and `withdrawn_day`.
- `POST /advisories/{id}/exploited` may carry `since`, the day exploitation began; the
  record's `exploited_day` is that day, otherwise the flag's `day`.
- Exposures are restated by moment: a scan, amendment or withdrawal changes what was true
  from its `day` on, and `GET /exposures` and `GET /summary` accept `as_of` as before.
- A scan may be dated up to 14 days below the highest accepted `day`; a late scan rewrites
  the days it covers only until the deployment's later scan. `last_scan_day` is the highest
  scan day.
- `GET /exposures` and `GET /summary` accept `known` together with `as_of`: day `as_of` as
  the service knew it at the end of day `known`, before the first request dated later.
- `POST /acceptances` records accepted risk until a day; an accepted exposure weighs
  nothing and is not overdue, and a plan leaves accepted exposures off.
- `POST /_test/import` accepts a stage-3 export (and stage-1 and stage-2 ones): its
  advisories were never revised, the quarter continues, and responses completed before the
  export replay exactly. After such an import a scan below the document's highest day is
  `409 stale_time` and `known` may not be below it. `GET /_test/export` writes version 4.

The operations dashboard is at `GET /dashboard` (no token): type the ops token into
`dashboard-token` and press `dashboard-open`. The page is served by this service and loads
nothing from another host.

## Self-check

With the service running:

```sh
python3 tests/smoke.py --base-url http://127.0.0.1:8080
```

`tests/smoke.py` starts its own copy of the service on a free port when `--base-url` is
omitted, so it also works as a standalone check of this folder.
