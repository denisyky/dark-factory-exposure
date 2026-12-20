# Exposure — Stage 1

A single-file Python standard-library HTTP service. No third-party packages and
no network access are needed at run time.

## Build and run with Docker

```sh
cd stage-1
docker build -t exposure-stage1 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage1
```

Then check readiness:

```sh
curl -s http://localhost:8080/health
```

The container listens on `PORT` (default `8080`). State is stored atomically in
`/app/data/state.json` and survives a container restart. To keep state across a
container replacement, mount a volume at `/app/data` (or set `STATE_PATH` to a
path on a persistent volume).

## Run directly (without Docker)

```sh
cd stage-1
PORT=8080 python3 server.py
```

`STATE_PATH` may be set to choose the state file; it defaults to
`<stage-1>/data/state.json`.

## Tests

```sh
cd stage-1
python3 test_server.py
```

The tests start the service in-process on an ephemeral port and cover
authentication, validation, days, tokens, releases, advisories, scans,
exposures, changes, plans, risk summary, idempotency, persistence, and
export/import.
