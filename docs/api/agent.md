# Agent API (`sentinel.agent`, migration 900)

An autonomous background agent. It runs the installed `omp` CLI headless (`omp -p --no-session --approval-mode yolo
--max-time 60m`, working directory = the user's home) with all of omp's tools (shell, file edits, web search, MCP) and
**no per-action approval**. It is outside Sentinel's approval, outbound-network and redaction pipeline: the only gate is
the setting below. Evidence can contain text written by malware, so a run started on an investigation can be steered by it.

Setting `agent.enabled` (boolean, default `false`; changed through `POST /settings` like any setting).
Feature `agent.run` in `GET /features`: `available` = omp found (on `PATH` or `%LOCALAPPDATA%\omp\omp.EXE`),
`enabled` = available and the setting is on.

## Routes

| Route | Purpose |
|---|---|
| `POST /agent/runs` | Body `{task (1-4000 chars), investigation_id?}`. `202 {job, run_id}`. `503 feature_unavailable` when the setting is off or omp is missing. `404` for an unknown investigation. |
| `GET /agent/runs?investigation_id=` | Paged list, newest first. |
| `GET /agent/runs/:id` | One run. |
| `POST /jobs/:id/cancel` | Stops the run: the omp process tree is killed (`taskkill /F /T`) and the run becomes `cancelled`. |

Run shape: `{id, investigation_id, task, status, job_id, output, exit_code, error, created_at, updated_at, finished_at}`.
`status` is `queued | running | completed | failed | cancelled | interrupted` (`interrupted` = Sentinel restarted while
it ran). `output` is omp's combined stdout/stderr with ANSI codes removed, the last 200,000 characters, updated about every
2 s while running. Exit code 0 is `completed`; any other exit code is `failed`.

Audit (category `execution`): `agent.run.start` (task text) and `agent.run.finish`. Nothing else the agent does is recorded
or restricted by Sentinel.
