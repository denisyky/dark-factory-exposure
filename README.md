# Exposure Factory — Dark Factory Hackathon

A three-seat coding-agent factory (planner / builder / checker) in BAND
Desktop built **Exposure**, a backend that tracks software deployments,
security advisories, scans, and daily patch plans.

## Results (honest)

- **stage-1/** — PASS, officially closed 15 Dec 2026. 36 tests OK,
  concurrency 50/50, independent checker suite 270/270.
- **stage-2/** — builder finished (HEAD 38b2ed1); checker gave no verdict;
  stage closed as-is by human decision.
- **stage-3/** — closed without a folder by human decision; its spec is
  covered by stage-4.
- **stage-4/** — PASS, officially closed 19 Dec 2026 at HEAD 2795d7aa.
  73 tests OK, independent checker suite 241 checks, 0 failures.

Docker was not installed on the build box, so images were not built/run;
verification was static review plus direct runs (see each RUN.md).

## Layout

- `FACTORY.md` — factory design, seats, flow, model/usage report
- `mandates/` — generic mandate file per seat (Harness/Model header)
- `room.json` — full BAND room session export (3,768 messages, unedited
  message payloads as returned by `band room messages --json`)
- `usage.json` — usage report (seats are non-Claude/Codex, see FACTORY.md)
- `stage-1/`, `stage-2/`, `stage-4/` — each a complete service:
  Dockerfile + RUN.md + source + tests

## Run

See `stage-1/RUN.md` (or stage-4/RUN.md). Python standard library only,
no outbound network needed.
