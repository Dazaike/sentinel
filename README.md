# Sentinel

An open source stick shift antivirus for Windows.

Most antivirus is an automatic. It picks the gear, quarantines whatever it likes, and tells you afterward. Sentinel is the
manual. It shows you what is running on your PC, grades it with rules you can read, and then waits for you. Nothing gets
killed, excluded, uploaded or run in a sandbox until you ask for it, and the riskier operations need an approval bound to
that exact action.

Sentinel does not ship its own signature engine and it does not replace Microsoft Defender. It is a local dashboard for
people who want to look at a suspicious machine themselves: live processes and connections, nine scan modules, static and
deep analysis of a file, threat intelligence, an optional AI second opinion, and a locked-down sandbox.

Version 1.0.1. Windows, Python 3.10+ standard library, PowerShell. It listens on `127.0.0.1:8765` and nowhere else.

## What you drive

| You do this | Sentinel does this | Sentinel does on its own |
|---|---|---|
| Watch | Lists processes and network connections, grades each with deterministic rules, shows signer, path and command line | The monitoring loop. It only reads from the machine and records what it saw in its own database. |
| Scan | Runs one of nine modules (below) and shows the graded output | Nothing. A scan starts when you press the button. |
| Investigate | Opens an investigation on a process, connection, file, folder, scan line or free-text question, then collects evidence | Nothing. Investigation evidence comes from jobs you start, and every job can be cancelled. |
| Ask | Explains the evidence with a local or cloud model, or answers questions about it | Nothing. The model cannot change a rule's severity. |
| Act | Ends a process after you confirm, saves an exclusion, accepts a rule exception, or runs a file in the sandbox | Nothing. Rule exceptions, sandbox runs and anything an MCP client asks for need a single-use approval for that exact operation. |

The one exception is the optional autonomous agent. It is off by default and it runs with no per-action approval. See
[Optional features](#optional-features).

## Scan modules

| Module | What it checks | Needs |
|---|---|---|
| Persistence | Run keys, Winlogon, LSA, AppInit, IFEO hijacks, startup folders, WMI subscriptions, services and drivers with signer | PowerShell |
| Tasks, processes, Defender | Scheduled tasks, tasks hiding under `\Microsoft\`, unsigned processes, script-host command lines, Defender state, exclusions and detection history | PowerShell |
| Network and accounts | Listeners, connections, hosts file, proxy, DNS, RDP/WinRM/SSH, firewall allow rules, local admins, non-standard root certificates | PowerShell |
| Capture history and artifacts | Screen, camera and mic consent history, recent executables in staging folders, browser extensions, native messaging hosts, PowerShell history, recent installs | PowerShell |
| Autoruns + VirusTotal | Every autostart location, signature-verified, with hashes checked against VirusTotal. Nothing is uploaded. | `tools/autorunsc64.exe`, administrator |
| Unsigned executables | Every unsigned executable under AppData, ProgramData, Temp, Downloads and Public, with SHA-256. Staging-folder files grade higher. | `tools/sigcheck64.exe` |
| Memory implants | Hollowed processes, injected PEs, shellcode, inline hooks, sleeping beacons. Report only, no dumps, no kills. | `tools/hollows_hunter64.exe`, administrator |
| Microsoft Safety Scanner, quick and full | Microsoft's standalone scanner. Detect-only, nothing is deleted. Full scans every file on every drive and takes one to several hours. | Administrator. Sentinel downloads `msert.exe` (about 200 MB) on first run and checks its Microsoft signature. |

Run Sentinel as administrator for full visibility. The header shows whether you are elevated.

## Home network

Scans → Home network lists every device on the PC's Wi-Fi or LAN. You start each scan with Scan now. It pings the /24 that
holds the PC's address, reads the ARP table, resolves hostnames and tries about 20 well-known TCP ports on each device. It
refuses to scan anything that is not a private address range. Each device shows its IP, MAC, hostname, open ports and a
camera/microphone flag. The flag is a guess from the vendor and open ports (an RTSP port means camera; a Google Cast port
means microphone), not proof. You can give each device a name that is kept between scans, and devices first seen in the
latest scan are tagged new.

Look up vendors is optional. It needs internet access turned on and your approval for each batch, and it sends only the
first three bytes of each MAC address to `api.macvendors.com`. Private (randomized) MAC addresses are never sent.
See [docs/api/lan.md](docs/api/lan.md).

## Install

1. Install Python 3.10 or newer.
2. Clone the repo.

   ```
   git clone https://github.com/Dazaike/sentinel.git
   cd sentinel
   ```

3. Put the scan tools in `tools/` (the folder is git-ignored, so create it). Sentinel does not bundle them.

   | File | Source |
   |---|---|
   | `autorunsc64.exe` | [Sysinternals Autoruns](https://learn.microsoft.com/sysinternals/downloads/autoruns) |
   | `sigcheck64.exe` | [Sysinternals Sigcheck](https://learn.microsoft.com/sysinternals/downloads/sigcheck) |
   | `hollows_hunter64.exe` | [hasherezade/hollows_hunter](https://github.com/hasherezade/hollows_hunter) |

   A scan whose tool is missing cannot run. The PowerShell modules and the live monitor need nothing extra.

4. Build the UI. You need [Bun](https://bun.sh). Without a build, Sentinel serves the older single-file dashboard, which has
   the live monitor, scans and exclusions but none of the investigation features.

   ```
   cd ui
   bun install
   bun run build
   cd ..
   ```

5. Start it. Right-click `Sentinel.cmd` and choose Run as administrator, or run `pythonw server.py --open` from an elevated
   prompt.

The dashboard opens at `http://127.0.0.1:8765`. Set `SENTINEL_PORT` to use another port.

Your data lives in `results/` (SQLite database `results/sentinel.db`, scan results, exclusions). Set `SENTINEL_DATA_DIR` to
move the database. When an upgrade needs a migration, Sentinel writes one backup to `results/backups/` first and keeps the
newest three.

## Investigations

An investigation is a case file for one target. Open it from the New investigation button, from any process, connection or
scan line, or by typing a question. Targets can be a process, connection, file, folder, scan finding or free-text search.
Search and folder investigations match against local data only: running processes, connections, saved scan output,
registered artifacts, and file names and paths under the folder you pick. Nothing is executed and nothing is sent anywhere.

Inside an investigation you can add:

- Static analysis of a PE file. It parses headers, imports, exports, resources, strings, entropy and Authenticode in an
  isolated worker process and never executes the file. capa, FLOSS, Detect It Easy and YARA are used if you configure them.
- Deep analysis through Ghidra headless, if you point Sentinel at an install. You can register reference files and compare a
  sample against them.
- Threat intelligence from VirusTotal, MalwareBazaar, URLhaus and AbuseIPDB, plus a Gemini-grounded web search. Results are
  stored as sources you can cite, with contradictions kept.
- History: a timeline, baselines, watchlists, a graph of related items, replay of the rules or the AI over old evidence, and
  Markdown, JSON or HTML export.
- Rule proposals. You can propose an exception for one file hash, preview what it would change, accept it with an approval,
  and roll it back. Four high-severity rules cannot be excepted.

## Optional features

All of these are off until you turn them on in Settings.

| Feature | What it needs | What stays under your control |
|---|---|---|
| Outbound network (`network.outbound_enabled`) | The toggle | Every outbound request is HTTPS-only, DNS-validated, size-capped, audited, and needs a per-request approval that binds the exact destination and payload. No file bytes are ever uploaded. |
| Threat intel providers | Toggle plus a key per provider | Keys are stored with Windows DPAPI and never returned by the API. |
| AI Explain and chat | A local OpenAI-compatible endpoint such as `http://127.0.0.1:11434/v1`, or an HTTPS cloud endpoint with a key | Local and cloud are told apart by the endpoint, with no fallback between them. Cloud sends a redacted payload only after you review the preview and approve it. Reasoning levels (Off to Max) are a per-request choice. |
| Sandbox | [Sandboxie-Plus](https://sandboxie-plus.com) | Runs a staged copy of a registered file in one dedicated box, `SentinelLab`, with the network off and never as administrator. Sentinel reads the box configuration back and refuses to start if it differs from the expected one. Sandboxie shares the host kernel, so this is not VM-grade isolation. The setting `sandbox.shared_kernel_ack` records that you accept that. |
| MCP server | `pip install -r requirements-mcp.txt` | Lets MCP clients such as Claude Code, Codex or OMP use Sentinel's tools. Default profile is read only. Every call is authorized and audited, and anything that changes the machine needs your approval for that call. See [docs/mcp.md](docs/mcp.md). |
| Autonomous agent | The `omp` CLI, and `agent.enabled` | Runs `omp` headless with all of its tools and no per-action approval, outside Sentinel's approval, outbound and redaction pipeline. Evidence can contain text written by malware, so a run started on an investigation can be steered by it. Read [docs/api/agent.md](docs/api/agent.md) before turning it on. |

## How it protects you from itself

- The server binds to `127.0.0.1`, checks Host and Origin, and requires a per-session token.
- Approvals are single-use, tied to the session, and tied to the exact operation. Restarting Sentinel invalidates pending
  ones.
- Everything shown from a sample or a model is treated as untrusted text. Direction-control characters are made visible.
- Credentials and obvious secrets are redacted before anything leaves the machine, and the preview shows what would be sent.
- Every consequential action lands in an audit log.

An independent QA pass found no critical or high issues, and every medium and low finding it filed is fixed. The full list is
in [SENTINEL_QA_SECURITY_REPORT.md](SENTINEL_QA_SECURITY_REPORT.md).

## Known limits

- The threat intel and AI provider adapters were written from provider documentation and tested with mocks. Check one hash
  lookup per provider on harmless data before relying on them.
- The capa, FLOSS, DIE, YARA and Ghidra adapters were tested against mocked runners, not the real binaries.
- The Sandboxie box settings were written from Sandboxie's documentation and tested against fakes, not a running engine. Run
  the setup and a harmless canary yourself before trusting a sandbox result.
- Sentinel grades with rules and heuristics. A clean result is not proof that a machine is clean, and a finding is not a
  verdict.
- Windows only.

## Tests

```
python -m unittest discover -s tests -t .
cd ui && bun test
```

Keep the `-t .` on the Python command. The Python suite has 1118 tests and takes about five minutes. The MCP tests skip
themselves when the `mcp` package is not installed.

## Layout

| Path | What is in it |
|---|---|
| `server.py`, `modules/` | The original single-process server, the live monitor, the PowerShell scan modules and their rules |
| `sentinel/` | The v1 API: foundation, ai, intel, staticanalysis, rules, deep, sandbox, history, triage, agent, lan, mcpgate |
| `sentinel_mcp/`, `mcp_server.py` | The MCP server, kept outside `sentinel/` on purpose |
| `ui/` | The React investigation UI |
| `tests/` | Python tests, including the QA suites in `tests/qa` |
| `docs/api/` | One interface document per package |
| `docs/integration/LEDGER.md` | Ownership, contracts and decisions from the v1 build |

## Docs

[MCP](docs/mcp.md) · [Foundation](docs/api/foundation.md) · [AI](docs/api/ai.md) · [Intel](docs/api/intel.md) ·
[Static](docs/api/static.md) · [Deep](docs/api/deep.md) · [Rules](docs/api/rules.md) · [Sandbox](docs/api/sandbox.md) ·
[History](docs/api/history.md) · [Triage](docs/api/triage.md) · [Agent](docs/api/agent.md) · [Home network](docs/api/lan.md) ·
[Frontend](docs/api/frontend.md) · [Changelog](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).
