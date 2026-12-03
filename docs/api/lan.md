# Home network API (`sentinel.lan`, migration 1100)

Inventory of the devices on this PC's LAN/Wi-Fi. A scan is a user-initiated job (`lan.scan`, light pool, 600 s). Its stages:

- **`sweep`:** `modules/lan.ps1` pings the /24 that holds the PC's address on the adapter with a default gateway, then reads
  the ARP table. Non-private ranges are refused.
- **`names`:** reverse DNS, with a 15 s overall limit.
- **`ports`:** TCP connect to 20 well-known ports per device, with a 0.6 s timeout per port.

Devices are identified by MAC. Neighbors without a MAC, multicast/broadcast MACs, and the network/broadcast addresses are
dropped.

Feature flags in `GET /features`:
- `lan.scan`: available on Windows.
- `lan.vendor_lookup`: enabled while `network.outbound_enabled` is on.

## Routes

| Route | Purpose |
|---|---|
| `POST /lan/scans` | Body `{}`. `202 {job, scan_id}`. `409 lan_scan_busy` while a scan runs. |
| `GET /lan/scans` | Paged, newest first. |
| `GET /lan/scans/:id` | One scan. |
| `GET /lan/devices?online=true\|false` | Paged. Sort order: online first, then router and this PC, then IP order. |
| `GET /lan/devices/:id` | One device (`id` = 12 lowercase hex of the MAC). |
| `POST /lan/devices/:id` | Body `{name?: string\|null (≤64), notes?: string (≤2000)}`. An empty name clears it. Returns the device. |
| `GET /lan/vendors/pending` | `{ouis, outbound_enabled}`: OUIs not yet looked up, randomized MACs excluded, at most 50. |
| `POST /lan/vendors/lookup` | Body `{approval_id?, ouis?}`. Responses: <ul><li>Without `approval_id`: `403 approval_required` with `details.approval_request`.</li><li>With `approval_id` and the approved `ouis`: `202 {job}`.</li><li>Outbound off: `503 feature_unavailable`.</li><li>Nothing pending: `409 conflict`.</li></ul> |

Scan shape: `{id, status, job_id, subnet, interface, device_count, new_count, error, created_at, finished_at}`.
- `status`: `queued | running | completed | failed | cancelled | interrupted`. `interrupted` means Sentinel restarted
  during the scan.
- `error` on a failed scan: `no_network`, `not_private`, `collect_failed`, `timeout`, or an exception type.

Device shape: `{id, mac, oui, name, notes, hostname, ip, online, is_self, is_gateway, randomized, new, open_ports, vendor,
vendor_status, classification, first_seen, last_seen}`.
- `online`: the device was seen by the latest completed scan.
- `new`: the device was first seen by the latest completed scan.
- `vendor_status`: `found | not_found | not_looked_up | randomized`.
- `classification`: `{capture: camera | camera_or_microphone | microphone | none | unknown, severity: info | low | med |
  high, reasons}`. It is heuristic: RTSP ports 554/8554 mean camera, Telnet means high severity, plus camera/IoT vendors,
  smart speaker/TV/phone vendors and Google Cast ports 8008/8009.

## Vendor lookup approval

Action `lan.vendor_lookup`. Target is exactly `{"scope": "lan"}`; params are `{"ouis": [...]}`. Each OUI must be pending
and unique.

The binding covers the digest of the sorted OUI list, the destination `api.macvendors.com` and a budget of one request per
OUI. The preview lists the OUIs and states that only manufacturer prefixes are sent.

The job (`lan.vendor_lookup`, 300 s) handles responses as follows:
- Requests are 1.1 s apart, through `ctx.outbound` with `policy="public"`.
- `200`: the vendor is cached.
- `404`: the OUI is cached as unknown.
- `429`: the job stops as `partial`.
- Any other failure: logged and not cached.

## Audit

- `system`: `lan.scan.start`, `lan.device.update`.
- `outbound`: `lan.vendor_lookup.submit`, plus one `outbound.request` per lookup.

Names and notes are stored in Sentinel only. Nothing is written to the router or the devices.
