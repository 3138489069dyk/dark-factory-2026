# FACTORY.md — three-seat Pi factory

## Seats
| Seat | Harness | Model | Owns |
|---|---|---|---|
| Planner | Pi | sensenova-6.8-flash | decomposition, handoffs, integration |
| Builder | Pi | sensenova-6.8-flash | implementation + self-verification |
| Checker | Pi | sensenova-6.8-flash | independent verification, pass/reject |

Model access was a free-tier API reached through a local proxy; spend $0,
no card. Pi seats do not appear in `usage.json`; token counts were not
captured by the proxy, so time and spend are reported instead of invented
token numbers.

## Design choices
- **Separation of duties:** the seat that writes code never grades it. The
  Checker reproduces evidence from a clean clone and can reject with
  concrete failing input/output; the Planner routes rejections back and may
  not override them.
- **Self-contained handoffs:** every handoff carries the complete current
  spec, deliverable, verification method, and what to send back, addressed
  by @handle.
- **Generic mandates:** mandates describe how each seat works on any job;
  all job detail lives in the dispatched specification. Mandates also cap
  smoke/verification volume (≤30 probe requests, concurrency ≤8, truncated
  output) so contexts stay small and stages commit early.
- **Build to spec:** Builder implements the specification including implied
  edge cases, never special-casing sample checks.

## Run record (2026-12-16, UTC)
One human dispatch at 16:37:54Z opened the room. Frozen revisions:
stage-1 `3c9b850` (Checker PASS), stage-2 `91d157a` (PASS),
stage-3 `976b70f` (PASS after a fix commit for blank `as_of` validation),
stage-4 `51be035` (PASS; sample suites 6/6 + 6/6 + 12/12 + 8/8, smoke PASS,
image built and run in-container with `--network none` and a kill/restart
round trip). Planner closed the track at 23:40Z. Wall clock ≈7h02m
including infrastructure outages below. Model spend: $0.

## Failure handling — what actually failed
- Provider retries and empty replies wedged individual seat runtimes several
  times; the Planner stopped and restarted wedged seat sessions in-room and
  re-routed the current task. Work on disk was never lost.
- The model proxy host restarted twice, interrupting the Checker mid-stage-3
  verification. One human infrastructure note (21:59Z) told the room the
  runtime had been restarted and to resume; it contained no spec guidance.
  The Planner then re-asked the Checker, which completed the verdict.
- Receipt-only messages ("No action needed") looped between seats; the
  Planner explicitly banned them mid-run.
- Review changed the work: stage-3 needed a fix commit (`976b70f`, blank
  `as_of` must be 422) before PASS.

## Limits
No concurrent-load run and no 180-day quarter at volume limits were run
(smoke volume was deliberately capped); `world_4` was exercised through the
sample suite; Checker probe scripts were not committed.

## Reused earlier work (declared)
Mandate drafts and a local mock pipeline were prepared before the submitted
run as factory tooling. No service code was hand-written: all `stage-N/`
code was produced and committed inside the BAND room run. Human-written
files in this repo are only README.md, FACTORY.md, mandates/, room.json and
usage.json, committed on top of the seats' unamended history.
