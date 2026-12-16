# Dark Factory — Exposure track

Three Pi seats (Planner / Builder / Checker) in one BAND room built all four
Exposure stages, each in its own complete, buildable folder:

| Folder | Frozen revision | Checker verdict |
|---|---|---|
| `stage-1/` | `3c9b85034c032f3993bef1c0cf0cdb5fa22e36ad` | PASS |
| `stage-2/` | `91d157a2ba660a1a2b938c1c17c46c631d40ed5f` | PASS |
| `stage-3/` | `976b70f14463f95b2cc02212683318feb6c2a3c4` | PASS |
| `stage-4/` | `51be03571d9b16b85ca63eb0d9ae2bc7754ccc95` | PASS |

How to read this repo: `mandates/` (the exact seat mandates used) →
`room.json` (full BAND room export) → `FACTORY.md` (design, costs, limits) →
`stage-N/` (service code; run instructions in each `stage-N/RUN.md`).

Each stage is a self-contained Python service with its own `Dockerfile`.
Sample suites at the frozen stage-4 revision: stage-4 6/6, stage-3 6/6,
stage-2 12/12, stage-1 8/8, verified by the Checker from a clean clone and
in-container.

Public repo: https://github.com/3138489069dyk/dark-factory-2026
