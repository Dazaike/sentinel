# MCP gate API (`sentinel.mcpgate`, migrations 1000-1099)

The gate is Sentinel's side of the MCP server. The MCP server itself (`mcp_server.py`, package `sentinel_mcp/`, outside
`sentinel/`) is a loopback client of the running Sentinel: **every tool call and every resource read** first calls
`POST /mcp/authorize` and ends with `POST /mcp/calls/:id/complete`. Because the decision is taken per call from the
current settings, a change in Settings applies to already connected clients on their next call.

All routes are under `/api/v1`, token-protected like every v1 route (`X-Token`), and answer the standard error envelope
`{"error": {"code", "message", "request_id", "details"}}`. Every POST body is schema-checked with
`additionalProperties: false` unless noted; violations are `422 validation_failed`.

The gate has no tool logic. It stores policy decisions, an append-only audit trail, per-call history, pending human
approvals and connection helpers. Nothing here can approve an action on behalf of a person: only the UI (a person
pressing Approve in Settings) calls `decide`, and Sentinel's own approvals (`POST /approvals`) are untouched.

## Settings (owner `mcp`, change through `POST /settings`)

| Key | Schema | Default | Meaning |
|---|---|---|---|
| `mcp.enabled` | boolean | `false` | Master kill switch. Off: every authorize answers `403 mcp_disabled`. |
| `mcp.profile` | `read_only` \| `investigation` \| `remediation` | `read_only` | Highest tier external clients may use. |
| `mcp.agent_profile` | same | `investigation` | Highest tier for the autonomous agent (client name `sentinel-agent`). |
| `mcp.disabled_tools` | array of tool names (max 200) | `[]` | Blocked whatever the profile. |
| `mcp.remediation_tools` | array of tool names (max 200) | `[]` | Remediation-tier tools that are individually enabled. |
| `mcp.http_enabled` | boolean | `false` | Serve MCP over HTTP on 127.0.0.1 (Sentinel's supervisor runs the child). |
| `mcp.http_port` | integer 1024-65535 | `8766` | Loopback port of the HTTP transport; must differ from Sentinel's own port. |

Feature `mcp.server` in `GET /features`: `available` always true, `enabled` = `mcp.enabled`.

## Tiers and the effective rule

Tier ranks: `read_only` = 1, `investigation` = 2, `remediation` = 3. Each tool in the catalog
(`sentinel/mcpgate/catalog.py`) has exactly one tier. For a client profile `P` (`mcp.agent_profile` when the client name
is `sentinel-agent`, else `mcp.profile`) a call to tool `T` is allowed iff

1. `mcp.enabled`, and
2. `rank(T.tier) <= rank(P)`, else denial reason `profile`, and
3. `T` is not in `mcp.disabled_tools`, else `disabled`, and
4. `T.tier != remediation` or `T` is in `mcp.remediation_tools`, else `not_enabled`.

`resources.read` is a pseudo tool (tier `read_only`): every `sentinel://` resource read is authorized under that name
and can be disabled like any tool.

`needs_approval` in the catalog: `null`; `"pending"` (all remediation tools: each call needs a person's approval in
Settings -> MCP server -> Pending approvals); `"intel.lookup"` (`lookup_virustotal`: the backing endpoint itself answers
`approval_required`, which the MCP process turns into a pending request carrying the approval request).

## Status, catalog, policy, connection

### `GET /mcp/status`

```json
{"enabled": false, "sdk": {"installed": true, "version": "1.28.1"}, "profile": "read_only", "agent_profile": "investigation",
 "transports": {
   "stdio": {"seen": true, "last_seen": "...", "pid": 1234},
   "http": {"enabled": false, "port": 8766, "running": false, "pid": null, "started_at": null, "uptime_s": null,
            "url": "http://127.0.0.1:8766/mcp", "last_seen": null, "reason": "the MCP server is switched off"}},
 "counts": {"calls_24h": 0, "errors_24h": 0, "denied_24h": 0, "pending": 0},
 "clients": [{"name", "version", "transport", "session_id", "first_seen", "last_seen", "calls"}],
 "startup_note": "..."}
```

`http.running` is true while a heartbeat from the HTTP process is younger than 20 s; `reason` explains why it is not
running (switched off, HTTP off, SDK missing, credential store unavailable, port equals Sentinel's port, or "not running
yet"). `errors_24h` counts `error` and `timeout` calls. `clients` are the clients seen in the last 24 h (max 50).
`stdio.seen` means a stdio server ever reported in; stdio servers are started by the MCP client, not by Sentinel.

### `GET /mcp/tools`

`{enabled, profile, agent_profile, items: [{name, tier, title, description, long_running, timeout_s, needs_approval,
effective: {allowed, reason}, disabled, remediation_enabled}]}`. `effective` is evaluated for the external profile and
**ignores the master switch** so tools can be configured before turning the server on. `reason` is `profile`,
`disabled`, `not_enabled` or `null`.

### `GET /mcp/policy?client=<name>`

`{enabled, client, profile, tools: [{name, tier, title, description, long_running, timeout_s, needs_approval, allowed,
reason}]}`. `client` defaults to `mcp-client`; `sentinel-agent` selects the agent profile. Unlike `/mcp/tools` this
honours the master switch (`reason: "mcp_disabled"` for every tool when off). The MCP process uses it to filter
`tools/list` and to answer `get_mcp_policy`.

### `GET /mcp/connection`

Server-built, copyable client configuration:

```json
{"python": "<python.exe>", "script": "<repo>\\mcp_server.py", "root": "<repo>", "sentinel_port": 8765,
 "stdio": {"command": "<python.exe>", "args": ["<script>"], "cwd": "<repo>",
           "env": {"SENTINEL_PORT": "8765", "SENTINEL_MCP_CLIENT": "<client-name>"}},
 "http": {"enabled": false, "port": 8766, "url": "http://127.0.0.1:8766/mcp", "token": "...", "token_set": true, "reason": null},
 "snippets": {"omp": [Snippet], "claude_code": [Snippet], "codex": [Snippet], "generic": [Snippet]}}
```

`Snippet = {label, language: json|shell|toml, text, target, note}`. `python` is `sys.executable` with `pythonw.exe`
replaced by `python.exe` (stdio needs a console process). `token` is the HTTP bearer token (credential
`mcp.http_token`, created on first read). When the secure credential store is unavailable, `token` is `null`,
`token_set` is false, `reason` is `secure credential store unavailable`, and snippets use the placeholder
`YOUR_SENTINEL_MCP_TOKEN`. The Codex HTTP snippet references the token through `bearer_token_env_var =
"SENTINEL_MCP_TOKEN"` and never embeds it. stdio needs no token.

### `POST /mcp/http-token/rotate`

Empty body (`{}`). Replaces the bearer token and returns the same body as `GET /mcp/connection`. Audit
`credential` / `mcp.token.rotate` (the token is never in the audit entry). `503 feature_unavailable` when the credential
store is unavailable. The supervisor restarts the HTTP child with the new token.

## Call lifecycle (used by the MCP process)

### `POST /mcp/authorize`

Body `{tool (1-80), client, args?: object}` with
`client = {name (1-120), transport: "stdio"|"http", version?, session_id?, run_id?: "agr_<28 hex>"}`. Body max 128 KiB.

Success `200 {call_id: "mcc_<28 hex>", profile, tier, needs_approval}`. A `running` row is inserted, the client is
upserted, and audit `execution` / `mcp.tool.call` (`actor: "mcp"`, `target: <tool>`, details `{call_id, tier, profile,
client, transport, args}`) is written. Arguments are redacted before they are stored or audited.

| Status | `error.code` | When |
|---|---|---|
| 403 | `mcp_disabled` | `mcp.enabled` is false. `details: {tool}` |
| 404 | `not_found` | Unknown tool name. |
| 403 | `agent_run_inactive` | Client `sentinel-agent` without a `run_id`, or the run is not currently `running`. `details: {tool, run_id}` |
| 403 | `tool_denied` | Effective rule failed. `details: {reason: profile|disabled|not_enabled, tool, profile, tier}` |
| 429 | `queue_full` | The client already has 16 `running` calls started within the last hour. |

Every denial writes a `denied` row in the call history and audit `execution` / `mcp.tool.denied` (outcome `denied`).
Check order: kill switch, agent run, profile/disabled/not_enabled, in-flight cap.

### `POST /mcp/calls/:id/complete`

Body `{status: ok|error|cancelled|timeout|approval_required, summary?, result_preview?, error_code?, duration_ms?}`
(`summary` max 2000, `result_preview` max 200000, `duration_ms` >= 0; max body 256 KiB). Returns the call row (shape
below). `summary` and `result_preview` are redacted and capped (500 / 4000 chars stored). `duration_ms` defaults to the
time since authorize. Audit `execution` / `mcp.tool.finish`, outcome `ok` for `ok`, `cancelled`, `approval_required` for
those statuses, `error` for `error` and `timeout`. Completing a call that is no longer `running` returns the stored row
unchanged (idempotent; no second audit entry). `404 not_found` for an unknown id. History is pruned to the newest 5000
rows.

### `GET /mcp/calls?tool=&status=&client=&limit=&offset=`

Paged, newest first (`{items, page: {limit, offset, total}}`). Call row:
`{id, ts, client_name, client_version, transport, session_id, tool, tier, profile, status, args, result_preview, summary,
error_code, duration_ms, finished_at}` with `status` in `running | ok | error | denied | approval_required | cancelled |
timeout | interrupted`. `interrupted`: the call was still `running` when Sentinel restarted (reaped at startup, with an
`info` event in the server log).

## Events and heartbeat

### `GET /mcp/events?level=&limit=&offset=`

Paged, newest first. Items `{id, ts, level: info|warn|error, source, message}`. The log keeps the newest 1000.

### `POST /mcp/events`

Body `{level: info|warn|error, source (1-80), message (1-4000)}`. `201 {ok: true}`. The message is redacted and capped
at 2000 chars. Written by the MCP process, the HTTP auth-failure throttle, and the supervisor (with the child's stderr
tail).

### `POST /mcp/heartbeat`

Body `{transport: stdio|http, pid?, port?, version?, started_at?, client?: {name, version?, session_id?}}` (this schema
allows additional properties). Updates the in-memory transport state shown by `/mcp/status` and, when `client` is given,
the client row. Returns `{ok: true}`. The HTTP process sends one every 5 s, stdio servers every 30 s.

## Pending human approvals

A pending action is the bridge between "an agent asked for a risky action" and "a person said yes". Lifecycle:
`pending` (waits up to 15 min) -> `approved` or `denied` (by a person in the UI) -> `consumed` (once; must be used within
5 min of approval) or `expired`. Expiry is evaluated lazily on every read and on consume.

Pending shape: `{id: "mcp_<28 hex>", tool, tier, title, args, args_digest, approval_request, approval_id, status,
client_name, created_at, decided_at, consumed_at, expires_at}`. `expires_at` is set while `pending` (created + 900 s) and
`approved` (decided + 300 s), else null. `args` and `approval_request` are redacted.

`args_digest` = sha256 over the canonical JSON of `{"tool": <name>, "args": <args without pending_id>}` (sorted keys, the
same helper in the gate and in the MCP process), so the call that is finally executed must carry exactly the arguments
that were approved.

### `POST /mcp/pending`

Body `{tool (1-80), client_name (1-120), args?: object, approval_request?: object|null}` (max 128 KiB). `201` with the
pending row. The tool must be tier `remediation` or have `needs_approval` set (`400 bad_request` otherwise; `404
not_found` for unknown tools). An open `pending` request with the same `args_digest` and `client_name` is returned
instead of creating a duplicate. `approval_request` is the `details` of an `approval_required` error from the backing
endpoint (`{action, target, params, preview}`); when present, approving requires a real Sentinel approval. Audit
`approval` / `mcp.pending.create`.

### `GET /mcp/pending?status=&limit=&offset=` and `GET /mcp/pending/:id`

Paged list newest first, and a single row (`404 not_found`).

### `POST /mcp/pending/:id/decide`

Body `{decision: approve|deny, approval_id?: "apv_<28 hex>"}`. Returns the updated row.

- `409 conflict` (`details.status`) when the request is no longer `pending` (decided, consumed or expired).
- Approving a request that has an `approval_request` requires `approval_id`: `400 bad_request` without it;
  the approval is looked up with `ctx.approvals.get` (`404 not_found` if unknown to this session) and must have the same
  `action` (`403 approval_invalid`, reason `wrong_action`) and be `active` (`403 approval_invalid`, reason
  `consumed|expired`). The id is stored with the pending row and returned by `consume` so the MCP process can pass it
  to the backing endpoint, which consumes it as usual.
- Approving or denying a request without `approval_request` (remediation tools) needs no `approval_id`; the UI asks for
  a confirmation instead.
- Audit `approval` / `mcp.pending.approve` or `mcp.pending.deny` (`actor: "user"`).

### `POST /mcp/pending/:id/consume`

Body `{args_digest: <64 hex>}`. Atomically moves `approved` -> `consumed` when the approval is under 5 min old and the
digest matches, then returns `{id, tool, approval_id, status: "consumed"}`. Otherwise `403 pending_invalid` with
`details.reason`:

| reason | Meaning |
|---|---|
| `not_approved` | Still `pending`, or `denied`. |
| `expired` | Not decided in 15 min, or decided more than 5 min ago. |
| `digest_mismatch` | The approval is intact but the arguments differ; it is **not** consumed. |
| `consumed` | Already used. |

`404 not_found` for an unknown id. Audit `approval` / `mcp.pending.consume` (outcome `rejected` with the reason on
failure).

## Self-test

### `POST /mcp/test`

Body `{tool?: string, args?: object}` (default tool `get_system_status`). `202 {job, estimate}` for job type
`mcp.test` (pool `light`, timeout 120 s). The job asks the running Sentinel server to spawn a short-lived stdio MCP server
and run: `spawn+initialize`, `tools/list`, `resources/list`, `prompts/list`, `tools/call <tool>`. The job result is
`{ok, steps: [{name, ok, ms, detail}], tools_listed, tool_result_preview}`. A runtime without the live server (the bridge
has no `mcp_selftest`) ends the job `blocked` with `error.code = feature_unavailable`. Poll with `GET /jobs/:id`.
The self-test's own calls go through the normal gate, so they appear in the call history under client
`sentinel-selftest` and obey the current profile.

## Never exposed

No tool exists for: shell or command execution, sandbox start/stop/cleanup/setup, accepting or rolling back rules,
baseline approval, storage cleanup, writing settings/providers/credentials, AI explain/chat, raw export,
starting an agent run, `/api/elevate`, `/api/shutdown`, `/api/reveal`. The gate cannot issue Sentinel approvals.

## Limits

The token lives in a page any local process can read, so the MCP layer is a policy and audit boundary for cooperating
clients, not a sandbox against hostile local code.
