# Exposure — Stage 2

A single-file Python standard-library HTTP service. No third-party packages and
no network access are needed at run time. It implements the stage-1 API plus
ecosystems, per-ecosystem version orders, yanks, freezes, plans whose upgrades
share slots within an ecosystem, importing a stage-1 export, and an operations
dashboard.

## Build and run with Docker

```sh
cd stage-2
docker build -t exposure-stage2 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage2
```

Then check readiness:

```sh
curl -s http://localhost:8080/health
```

The container listens on `PORT` (default `8080`). State is stored atomically in
`/app/data/state.json` and survives a container restart, including an abrupt
one. To keep state across a container replacement, mount a volume at
`/app/data` (or set `STATE_PATH` to a path on a persistent volume).

## Run directly (without Docker)

```sh
cd stage-2
PORT=8080 python3 server.py
```

`STATE_PATH` may be set to choose the state file; it defaults to
`<stage-2>/data/state.json`.

The operations dashboard is served at `/dashboard` (no token needed for the
page itself; the page asks for the ops token to read the fleet).

## Tests

```sh
cd stage-2
python3 test_server.py
```

The tests start the service in-process on an ephemeral port and cover
authentication, validation, days, tokens, releases, advisories, scans,
exposures, changes, plans, risk summary, idempotency, persistence,
export/import, per-ecosystem version syntax and order, package identity across
ecosystems, yanks, freezes, plan slot sharing, importing a stage-1 export, and
the dashboard page.

## Docker was not run here

Docker is not installed on the build machine, so the image was not built or
started. The service was verified by running it directly with `PORT` set and
exercising it over HTTP; the `Dockerfile` and this file are provided for
inspection.
