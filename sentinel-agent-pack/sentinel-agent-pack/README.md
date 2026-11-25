# Sentinel AI — Claude Code subagent implementation pack

Copy this entire directory into your Sentinel repository (for example `docs/sentinel-agent-pack/`). Open Claude Code in the repository root and send:

> Read `docs/sentinel-agent-pack/00_MASTER_PROMPT.md` and execute it. Deploy the specified subagents with their individual Markdown instructions and shared contract. Implement the features, integrate the work, and run the required tests. Do not merely summarize the files.

Adjust the path if you place the directory elsewhere. The master prompt defines four waves, agent ownership, merge order, safety gates, and final reporting. Agent 1 is blocking; Agents 2–5 and 8 work in parallel; Agents 6, 7 and 9 follow; Agent 10 independently tests the integrated result. These are proposed work orders based on the described Sentinel architecture, not a source-code inspection. The lead must reconcile actual repo interfaces before editing. Sandbox execution is gated until containment is independently verified; development uses harmless fixtures.
