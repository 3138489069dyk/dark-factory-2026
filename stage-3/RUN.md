# Stage 3 — Exposure service (requirements, `via` and reading the past)

Python 3.12, standard library only: nothing is installed at run time and the process opens
no outbound connection. State is a journal under `STATE_DIR` (`/data` in the image), so it
survives a restart of the container, including a kill. The stage-1 and stage-2 requirements
still apply: the stage-1 and stage-2 sample suites pass against this service, and
`POST /_test/import` accepts the exports of both earlier stages.

## Build and start (one command)

```sh
docker build -t exposure-stage-3 . && docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-3
```

The service listens on `$PORT` (default 8080). `GET /health` answers
`200 {"status": "ok"}` once it is ready, which takes about a second. Keep the container's
`/data` volume to keep state across a restart:

```sh
docker build -t exposure-stage-3 . && docker run -d --name exposure -p 8080:8080 \
  -e PORT=8080 -v exposure-data:/data exposure-stage-3
```

## Run it natively (no Docker)

From this folder:

```sh
PORT=8080 STATE_DIR=/tmp/exposure-state python3 -m app
```

`STATE_DIR` defaults to `/data`; use a writable folder when running outside the image.
Kill the process with `SIGKILL` and start it again on the same `STATE_DIR` to see that every
answer it already gave still holds.

## What stage 3 adds

- A release may carry `requires`: up to 10 requirements, each naming another package of the
  same ecosystem and a range in that ecosystem's order. The release record always shows
  `requires` (`[]` when there is none).
- Every exposure shows `via`: the top-level packages of its deployment that reach its
  package by following requirements, by package name, in package order.
- A plan keeps every requirement of and on an upgraded package holding once the deployment's
  upgrades are carried out together, and it leaves no slot unused when a set of one
  deployment's upgrades would close an open exposure.
- `GET /exposures`, `GET /summary` and `GET /deployments/{id}` accept `as_of`: a day from 0
  (or from the day an imported earlier-stage document records) to the highest accepted day.
- `POST /_test/import` accepts a stage-2 export (and a stage-1 one): its releases require
  nothing, ecosystems are kept, the quarter continues, pre-export responses replay, and
  `as_of` may not name a day before the imported one. `GET /_test/export` writes this
  service's own format (version 3), including the history `as_of` reads.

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
