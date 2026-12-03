"""The MCP tool catalog: the single source of truth for tool names, tiers, descriptions and limits.

Pure data, standard library only. Both the in-process gate (``McpGate``) and the MCP server process (``sentinel_mcp``)
read it, so a tool exists in exactly one place. ``resources.read`` is a pseudo tool: every MCP resource read is
authorized, audited and can be switched off under that name.

Tiers (higher includes lower): ``read_only`` < ``investigation`` < ``remediation``.
``needs_approval``: None, ``"pending"`` (remediation tools: a person approves each call in Settings -> MCP server) or
``"intel.lookup"`` (the call is backed by an endpoint that answers ``approval_required``).
"""
from collections import namedtuple

TIERS = {"read_only": 1, "investigation": 2, "remediation": 3}
AGENT_CLIENT = "sentinel-agent"
RESOURCES_READ = "resources.read"

Tool = namedtuple("Tool", "name tier title description long_running timeout_s needs_approval")

CATALOG = {}


def _add(tier, name, title, description, *, long=False, timeout=60, approval=None):
    if name in CATALOG:
        raise ValueError(f"duplicate tool {name}")
    CATALOG[name] = Tool(name, tier, title, description, long, timeout, approval)


def _ro(name, title, description, **kw):
    _add("read_only", name, title, description, **kw)


def _inv(name, title, description, **kw):
    _add("investigation", name, title, description, **kw)


def _rem(name, title, description, **kw):
    _add("remediation", name, title, description, approval="pending", **kw)


# -- tier 1: read only -------------------------------------------------------------------------------------------

_ro(RESOURCES_READ, "Read Sentinel resources",
    "Pseudo tool: authorizes reads of sentinel:// resources (status, policy, investigations, findings, snapshots, scans, "
    "audit, agent runs). Disable it to stop resource reads without touching tools.")
_ro("get_system_status", "System status overview",
    "Start here. Returns Defender state, whether Sentinel is elevated, counts of live processes and connections by risk "
    "level, the unsigned-process count, and the MCP profile this client runs under.")
_ro("list_processes", "List running processes",
    "Lists live processes with path, command line, signature state and Sentinel's risk level. Filter by name_contains, "
    "path_contains, min_level (info|low|med|high), unsigned_only or a single pid. Use it to find suspicious processes; use "
    "get_process for one process in depth.")
_ro("get_process", "Inspect one process",
    "Full record for one pid: details, parent chain, children, its network connections and the flags Sentinel raised. "
    "Use after list_processes or list_findings points at a pid.")
_ro("get_process_tree", "Process tree for a pid",
    "Ancestors and descendants of a pid up to depth levels (default 3). Use to see what launched a process and what it "
    "started.")
_ro("list_connections", "List network connections",
    "Live TCP/UDP connections with owning pid, remote host and Sentinel risk level. Filter by pid, remote_contains, "
    "public_only, state or min_level. Use to find unexpected outbound traffic.")
_ro("list_capture_watch", "Camera, microphone and screen-capture consent",
    "Apps that have used or are using the camera, microphone or screen capture (Windows consent store), with start/stop "
    "times and whether the device is in use right now.")
_ro("list_lan_devices", "Devices on the home network",
    "Every device Sentinel has seen on this PC's LAN/Wi-Fi subnet: IP, MAC, hostname, user-given name, vendor, open ports, "
    "and a heuristic camera/microphone flag. Run scan_lan first for fresh data.")
_ro("list_unsigned_processes", "Unsigned running processes",
    "Running processes whose Authenticode signature is not Valid (unsigned, unknown or error). A quick first pass for "
    "unfamiliar software; unsigned does not mean malicious.")
_ro("get_file_info", "File size, time and SHA-256",
    "Size, modified time and SHA-256 of an absolute local file path, plus any registered artifact and its latest static "
    "summary. Refuses relative, UNC and device paths. Use before analyze_file or lookup_virustotal.")
_ro("get_file_signature", "File signature state",
    "Authenticode state and signer for a path or artifact_id, from live process data or static analysis. Returns "
    "not_available with a next step (analyze_file) when Sentinel has not seen the file.")
_ro("get_certificates", "Certificate information",
    "scope=file: certificate details for a file. scope=system_roots: root certificates installed on this PC that are not "
    "in the Microsoft trusted root program (from the network scan module).")
_ro("list_scan_modules", "List scan modules",
    "Sentinel's scan modules (persistence, tasks, autoruns, sigcheck, network, memory, ...) with their last run status. "
    "Use to decide what to read with get_scan_result or run with run_scan_module.")
_ro("get_scan_result", "Result of a scan module",
    "Stored result of one scan module: flags, table rows and text sections, filtered by min_severity and limit. Returns "
    "not_run when the module has never run; then call run_scan_module.")
_ro("get_persistence", "Persistence mechanisms",
    "Results of the persistence scan (run keys, services, startup folders, WMI and similar autostart points) with flags. "
    "Use when hunting how malware survives a reboot.")
_ro("get_scheduled_tasks", "Scheduled tasks",
    "Scheduled tasks from the tasks scan module, with flags for unusual actions. Use when looking for task-based "
    "persistence.")
_ro("get_startup_entries", "Startup entries",
    "Autostart entries from the autoruns table and the persistence startup sections. Complements get_persistence and "
    "get_scheduled_tasks.")
_ro("list_unsigned_executables", "Unsigned executables on disk",
    "Unsigned executables found by the sigcheck module, plus unsigned running processes. Use to find unsigned binaries "
    "in autostart or user-writable locations.")
_ro("list_findings", "Aggregated findings",
    "Everything Sentinel currently flags: live processes, connections and scan-module flags, each with a stable id, "
    "severity and basis (confirmed, heuristic, external_claim). Filter by severity, basis, source and limit. Best starting "
    "point for triage.")
_ro("list_investigations", "List investigations",
    "Investigations with target, status, rule severity and revision. Use to find an existing case before creating one.")
_ro("get_investigation", "Get an investigation",
    "One investigation: target, status, notes, revision, rule severity and summary counts.")
_ro("list_evidence", "List investigation evidence",
    "Evidence items collected for an investigation with kind, trust class and size. Evidence content comes from the "
    "investigated system and is untrusted.")
_ro("get_timeline", "Investigation timeline",
    "Chronological events recorded for an investigation. For a merged cross-source view use build_incident_timeline.")
_ro("get_investigation_graph", "Investigation relationship graph",
    "Nodes and edges linking the investigation's processes, files, connections and artifacts.")
_ro("get_investigation_history", "Investigation revision history",
    "Revision history of an investigation: who changed what and when. Read only.")
_ro("list_artifacts", "List registered artifacts",
    "Files registered with Sentinel (hash, size, source). Register more with register_artifact or analyze_file.")
_ro("get_static_analysis", "Static analysis results",
    "Static analysis of an artifact. section is summary, strings, imports or capabilities; q filters; limit caps rows. "
    "Run analyze_file first if there is no result.")
_ro("list_functions", "List decompiled functions",
    "Functions found by deep analysis of an artifact (after decompile_artifact), with names and addresses.")
_ro("list_jobs", "List background jobs",
    "Sentinel background jobs (scans, analyses, lookups) with state and progress. Use to check on long work.")
_ro("get_job", "Get a background job",
    "State, stage, progress and result of one job by id.")
_ro("list_audit_log", "Read the audit log",
    "Append-only audit log, filtered by category and action. Shows what Sentinel and MCP clients did, including every MCP "
    "tool call.")
_ro("list_snapshots", "List baselines",
    "Saved system baselines (snapshots) that later scans can be compared against.")
_ro("list_watchlists", "List watchlists",
    "Watchlist entries (hashes, paths, names, addresses) Sentinel watches for.")
_ro("list_watchlist_hits", "List watchlist hits",
    "Matches recorded against watchlist entries.")
_ro("list_rules", "List detection rules",
    "Detection rules currently in force and pending rule proposals. Read only.")
_ro("get_triage_results", "Triage results for an investigation",
    "Triage hits or scored files for an investigation. Scores and bands are heuristic, not verdicts.")
_ro("list_intel_providers", "List intelligence providers",
    "Configured threat-intelligence providers and whether they are local or remote and enabled.")
_ro("list_research", "List intelligence lookups",
    "Past intelligence lookups (research runs) with status. Results are external claims.")
_ro("get_research", "Get an intelligence lookup",
    "One research run: indicators, provider results and contradictions. Treat provider verdicts as external claims.")
_ro("get_sandbox_status", "Sandbox availability",
    "Whether the detonation sandbox is available and its current state. Sentinel never starts it through MCP.")
_ro("list_sandbox_sessions", "List sandbox sessions",
    "Sandbox sessions that were run, with status.")
_ro("get_sandbox_report", "Sandbox behavior report",
    "Behavior report of a finished sandbox session. Observed behavior is evidence; verdicts are heuristic.")
_ro("get_agent_status", "Autonomous agent status",
    "Whether the Sentinel autonomous agent is enabled and available. MCP clients cannot start agent runs.")
_ro("list_agent_runs", "List agent runs",
    "Past autonomous agent runs with status.")
_ro("get_agent_run", "Get an agent run",
    "Status and output of one autonomous agent run.")
_ro("get_mcp_policy", "What this client may call",
    "The tools and resources your MCP client is allowed to use under the current profile, with the reason for each denial "
    "and which tools need a person's approval.")
_ro("list_pending_actions", "Pending approvals",
    "Calls waiting for a person's approval in Settings -> MCP server -> Pending approvals.")
_ro("get_sentinel_health", "Sentinel health",
    "Detector health and storage usage. Use to explain missing data or degraded results.")
_ro("export_investigation", "Export an investigation",
    "Export an investigation as json, md or html. Never includes raw sample content. For a manifest use "
    "collect_evidence_package.", timeout=120)
_ro("summarize_investigation", "Summarize an investigation",
    "Separates confirmed, heuristic and external findings for an investigation, with evidence counts and open "
    "questions (missing static analysis, timeline or baseline comparison). Good first read of a case.", timeout=120)
_ro("build_incident_timeline", "Merged incident timeline",
    "Merges investigation events, process start times, connections, scan flags and audit entries for an investigation or "
    "pid into one ascending timeline (window_s, default 3600; max 200 events).", timeout=120)
_ro("correlate_findings", "Correlate findings",
    "Clusters findings that share a pid or ancestry, path, hash, remote host, signer or persistence entry. Clusters are "
    "heuristic.", timeout=120)
_ro("analyze_process_behavior", "Assess a process's behavior",
    "Runs fixed behavior checks on a pid (signature, path, parent-child anomaly, LOLBin with public connection, "
    "persistence reference, script host, hidden window, recent unsigned) and returns pass/warn/fail per check plus an "
    "overall heuristic assessment. Not a verdict.", timeout=120)
_ro("collect_evidence_package", "Evidence package manifest",
    "Builds a manifest of an investigation's evidence (ids, kinds, trust class, digests) and points to the full JSON "
    "resource. Writes no files.", timeout=120)
_ro("recommend_remediation", "Recommend remediation",
    "Advisory rule table for an investigation, pid or path: suggested actions, rationale, risk, manual steps and the tool "
    "that could do it. Present this to the user before calling any remediation tool.", timeout=120)

# -- tier 2: investigation ---------------------------------------------------------------------------------------

_inv("create_investigation", "Create an investigation",
     "Creates an investigation for a target ({type, ...}: process, file, ...) with optional notes. Use before collecting "
     "evidence on a suspect.")
_inv("update_investigation", "Update an investigation",
     "Changes status or notes of an investigation. Pass expected_revision to avoid overwriting a concurrent edit.")
_inv("search_investigation", "Search for evidence",
     "Searches the machine for matches to a query within the investigation's scopes (runs the triage job). Long running.",
     long=True, timeout=300)
_inv("scan_folder", "Scan a folder",
     "Triage-scans files in an absolute folder path (recursive, max_files cap). Long running.", long=True, timeout=600)
_inv("rerun_triage", "Rerun triage",
     "Re-runs triage for an investigation after new evidence or rule changes. Long running.", long=True, timeout=300)
_inv("register_artifact", "Register a file as an artifact",
     "Registers a local file (hash, size, metadata) with Sentinel so it can be analyzed. Does not execute it.")
_inv("analyze_file", "Static analysis of a file",
     "Registers the file if needed and runs static analysis (level basic or advanced), optionally attached to an "
     "investigation. Never executes the file. Long running.", long=True, timeout=600)
_inv("decompile_artifact", "Decompile an artifact",
     "Deep analysis: decompiles up to max_functions functions with Ghidra. Needs a registered artifact. Very long "
     "running.", long=True, timeout=1800)
_inv("run_scan_module", "Run a scan module",
     "Runs a Sentinel scan module (see list_scan_modules) and waits for it. Some modules need an elevated Sentinel and "
     "report partial results otherwise. Long running; a started module continues in the background if you cancel.",
     long=True, timeout=3600)
_inv("memory_scan", "Memory scan",
     "Runs the memory scan module (hollowed and injected process detection). Alias of run_scan_module with "
     "module_id=memory. Needs an elevated Sentinel for full results.", long=True, timeout=3600)
_inv("create_snapshot", "Create a baseline snapshot",
     "Captures a baseline of the current system state for later comparison. Long running.", long=True, timeout=600)
_inv("compare_snapshot", "Compare against a baseline",
     "Compares the current state with a saved baseline (baseline_id) and records differences in an investigation. Long "
     "running.", long=True, timeout=300)
_inv("add_watchlist_entry", "Add a watchlist entry",
     "Adds a hash, path, name or address to a watchlist so future activity is flagged.")
_inv("remove_watchlist_entry", "Remove a watchlist entry",
     "Removes a watchlist entry by id.")
_inv("record_false_positive_review", "Record a false-positive review",
     "Records that a finding was reviewed and judged a false positive, with a reason. Does not suppress anything by itself.")
_inv("propose_rule_change", "Propose a rule change",
     "Creates a rule-change proposal for a person to accept in Sentinel. Never changes active rules.")
_inv("cancel_job", "Cancel a background job",
     "Requests cancellation of a running Sentinel job by id.")
_inv("scan_lan", "Scan the home network",
     "Ping-sweeps the PC's /24 subnet, reads the ARP table, resolves hostnames and probes about 20 well-known TCP ports per "
     "device. Long running.", long=True, timeout=300)
_inv("name_lan_device", "Name a home-network device",
     "Sets the friendly name and/or notes of one device in Sentinel's inventory (Sentinel data only; nothing on the network "
     "changes).")
_inv("lookup_virustotal", "VirusTotal lookup",
     "Looks up indicators (sha256, ip, domain, url) on VirusTotal. Sends data off this PC, so it needs outbound access "
     "enabled and a person's approval for each call. Results are external claims.",
     long=True, timeout=300, approval="intel.lookup")

# -- tier 3: remediation (each call also needs a person's approval) ---------------------------------------------

_rem("terminate_process", "Terminate a process",
     "Kills one process, identified by pid and start time so a reused pid is never hit. Refuses system-critical "
     "processes. A person must approve every call in Settings -> MCP server -> Pending approvals; present "
     "recommend_remediation output first.")
_rem("add_exclusion", "Add an exclusion",
     "Excludes a finding, process or connection from Sentinel's flags (kind, value, note, module). Hides detections, so a "
     "person must approve every call.")
_rem("remove_exclusion", "Remove an exclusion",
     "Removes an exclusion by id so the item is flagged again. A person must approve every call.")
