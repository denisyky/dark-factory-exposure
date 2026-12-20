# Exposure — Stage 4

A single-file Python standard-library HTTP service. No third-party packages and
no network access are needed at run time. It implements the stage-1, stage-2,
stage-3 and stage-4 APIs: ecosystems and version orders, yanks, freezes,
dependency-aware plans with shared slots, scans and advisories over time,
late scans, `known` reads, accepted risk, stage-1/2/3 imports, and the
operations dashboard.

## Build and run with Docker

```sh
cd stage-4
docker build -t exposure-stage4 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage4
```

Then check readiness:

```sh
curl -s http://localhost:8080/health
```

The container listens on `PORT` (default `8080`). State is stored atomically in
`/app/data/state.json` and survives a restart, including an abrupt one. To keep
state across a container replacement, mount a volume at `/app/data` (or set
`STATE_PATH` to a path on a persistent volume).

## Run directly (without Docker)

```sh
cd stage-4
PORT=8080 python3 server.py
```

`STATE_PATH` may be set to choose the state file; it defaults to
`<stage-4>/data/state.json`. The operations dashboard is served at
`/dashboard` (no token is needed for the page itself; the page asks for the ops
token to read the fleet).

## Tests

```sh
cd stage-4
python3 test_server.py
```

The tests start the service in-process on an ephemeral port and cover
authentication, validation, days, tokens, releases, advisories, scans,
exposures, changes, plans including rule 3/4 dependency cases, risk summary,
idempotency, persistence, export/import, ecosystems, yanks, freezes, shared
plan slots, imports from stage-1 and stage-2 exports, stage-3 imports with the
import scan floor, late scans, `as_of`/`known`, amendments, withdrawals,
exploited `since`, accepted risk, and the dashboard page.

## Docker was not run here

Docker is not installed on the build machine, so the image was not built or
started. The service was verified by running it directly with `PORT` set and
exercising it over HTTP; the `Dockerfile` and this file are provided for
inspection.
