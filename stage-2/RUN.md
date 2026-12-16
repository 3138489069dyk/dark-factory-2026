# Stage 2 — Exposure service (ecosystems and the dashboard)

Python 3.12, standard library only: nothing is installed at run time and the process opens
no outbound connection. State is a journal under `STATE_DIR` (`/data` in the image), so it
survives a restart of the container, including a kill. The stage-1 service's checks still
pass against this service, and `POST /_test/import` accepts a stage-1 export.

## Build and start (one command)

```sh
docker build -t exposure-stage-2 . && docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-2
```

The service listens on `$PORT` (default 8080). `GET /health` answers
`200 {"status": "ok"}` once it is ready, which takes about a second. Keep the container's
`/data` volume to keep state across a restart:

```sh
docker build -t exposure-stage-2 . && docker run -d --name exposure -p 8080:8080 \
  -e PORT=8080 -v exposure-data:/data exposure-stage-2
```

## Run it natively (no Docker)

From this folder:

```sh
PORT=8080 STATE_DIR=/tmp/exposure-state python3 -m app
```

`STATE_DIR` defaults to `/data`; use a writable folder when running outside the image.
Kill the process with `SIGKILL` and start it again on the same `STATE_DIR` to see that every
answer it already gave still holds.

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
