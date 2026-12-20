# Dark Factory — FACTORY.md

A three-seat coding-agent factory running in BAND Desktop. The human driver
dispatches one stage at a time into the room; the factory plans, builds, and
independently verifies it, with no human steering in between (neutral
reminders were used only when a seat turn was cut by infrastructure restarts;
every human message is visible in room.json).

## Seats

| Seat | Mandate | Owns | Never does |
|---|---|---|---|
| df-planner | `mandates/df-planner.md` | Stage plan, acceptance criteria, handoffs, stage closure | Write production code |
| df-builder | `mandates/df-builder.md` | Implementation, tests, small commits, build/run evidence | Judge its own work |
| df-checker | `mandates/df-checker.md` | Independent verification from a clean checkout, adversarial cases, PASS/FAIL verdict | Edit production code |

Mandates are generic: no task-specific names, paths, fields, or error codes.
Task detail lives only in the job dispatched into the room.

## Flow per stage

1. Planner posts scope, acceptance criteria, out-of-scope, evidence required,
   with the full spec verbatim. @df-builder
2. Builder implements, runs the full test suite, commits in small logical
   commits, hands off with exact commands, outputs, and the full committed
   revision. @df-checker
3. Checker verifies independently from a clean checkout, checks every
   criterion, adds adversarial cases, returns PASS or FAIL with the smallest
   reproduction. @df-planner @df-builder
4. Planner closes the stage, or sends a bounded fix request.

## What happened (evidence in room.json)

- Stage-1: builder HEAD f3fed1b got a narrow checker FAIL (AC19: 50
  concurrent scan requests lost connections; POST /plans 3.324s). After the
  fix round, HEAD 0d591a2: concurrency 50/50 x3, POST /plans 0.228s,
  36 tests OK, independent suite 270/270 — checker PASS, stage closed
  15 Dec 2026.
- Stage-2: builder finished at HEAD 38b2ed1; checker turns were repeatedly
  cut and no verdict was given; the human closed stage-2 as-is.
- Stage-3: planner handoff never landed (turns cut by restarts); the human
  closed stage-3 without a folder and dispatched stage-4 covering the
  stage-3+4 specs.
- Stage-4: PASS, closed 19 Dec 2026 at HEAD 2795d7aa — 73 tests OK,
  independent checker suite 241 checks 0 failures, POST /plans 0.563s at
  41,040 open exposures. Docker was not installed on the box, so images
  were not built/run; static review plus direct runs only.

## Runtime / model / spend

- Harness: OpenCode (open-source) x3 seats in BAND Desktop v0.6.3.
- Model: `opencode/deepseek-v4.1-flash-free` (free tier).
- Paid spend: **$0** — no paid credits, no card. Non-Claude/Codex seats do
  not appear in Band's usage export (`band usage rooms/agents` returned no
  sessions); this section is the manual usage report.
- Compute: one free-tier cloud box, awake only during active runs
  (about 200 credits/hour of its free allowance; ~1,800 credits used
  15–19 Dec 2026).
- Reused open-source: BAND Desktop, OpenCode, Python standard library only
  in the services. No runtime network calls in the services.

## Rules of the factory

- Evidence over opinion: quote commands and outputs, not impressions.
- Prefer the standard library and already-declared dependencies.
- Secrets from environment variables only; never commit keys.
- Blocked means say so in the room with the exact error; never guess silently.
