"""Intelligence provider adapters.

Remote adapters only *build* a request for a fixed provider endpoint (indicator in a fixed path segment, query
parameter or form field after strict normalization) and *interpret* the provider's JSON. They never send anything
themselves: the service sends via ``ctx.outbound.request(..., policy="public", max_redirects=0)``.

Every response field is untrusted: values are type-checked, sanitized and capped; provider-supplied links are only
kept when they point at the provider's own report pages; indicator URLs from responses are defanged display text.

The request/response mappings follow each provider's public API documentation as known to the author; they could
not be verified live from this environment (see docs/api/intel.md "Unverified assumptions").
"""
import json
import re
from urllib.parse import quote, urlencode

from .sanitize import EXCERPT_MAX, as_int, clean, defang_url, epoch_iso, str_list, text_iso

FLAGGED, NOT_FLAGGED, UNKNOWN = "flagged", "not_flagged", "unknown"
ABSENCE_NOTE = "Absence from a provider's data set is not evidence that the indicator is safe."


def result(status, assessment, summary, source=None, error=None):
    return {"status": status, "assessment": assessment, "summary": summary, "source": source, "error": error}


def failure(code, message):
    return result("error", UNKNOWN, {}, None, {"code": code, "message": message})


def source(url, title, excerpt, published_at=None):
    return {"url": url, "title": clean(title, 200), "excerpt": clean(excerpt, EXCERPT_MAX), "published_at": published_at}


class Provider:
    id = name = ""
    locality = "remote"
    host = None
    indicator_types = ()
    requires_credential = True
    adapter_version = "1"
    terms_note = ""
    max_bytes = 2 * 1024 * 1024
    timeout_s = 20.0

    def info(self):
        return {"id": self.id, "name": self.name, "locality": self.locality, "endpoint_host": self.host,
                "indicator_types": list(self.indicator_types), "requires_credential": self.requires_credential,
                "adapter_version": self.adapter_version, "terms_note": self.terms_note}


class RemoteProvider(Provider):
    auth_header = ""

    def build(self, ind, api_key):
        """-> ``{"method", "url", "headers", "body": bytes|None, "fields": {name: value sent}}``"""
        raise NotImplementedError

    def preview(self, ind):
        """Exactly what will be sent, minus the API key value."""
        r = self.build(ind, None)
        path, _, query = r["url"].partition("?")
        return {"provider": self.id, "provider_name": self.name, "host": self.host, "method": r["method"],
                "url": r["url"], "path": path[len(f"https://{self.host}"):], "query": query or None,
                "form_fields": r["fields"] if r["body"] else {}, "sends": {"type": ind["type"], "value": ind["value"]},
                "headers": [f"{self.auth_header}: <your {self.name} API key, not shown>", "Accept: application/json"]}

    def _headers(self, api_key, form=False):
        h = {"Accept": "application/json", "User-Agent": "Sentinel-intel/1"}
        if api_key is not None:
            h[self.auth_header] = api_key
        if form:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        return h

    def _form(self, ind, api_key, path, fields):
        return {"method": "POST", "url": f"https://{self.host}{path}", "headers": self._headers(api_key, True),
                "body": urlencode(fields).encode("ascii"), "fields": dict(fields)}

    def parse(self, ind, status, payload):
        """-> result dict, or None when the status/payload is not something this adapter understands."""
        raise NotImplementedError


class VirusTotal(RemoteProvider):
    id, name, host = "virustotal", "VirusTotal", "www.virustotal.com"
    indicator_types = ("sha256", "domain", "ip")
    auth_header = "x-apikey"
    adapter_version = "vt-v3.1"
    terms_note = ("VirusTotal API v3 (personal API key). Public keys are for non-commercial use and are rate limited "
                  "(documented as 4 requests/minute, 500/day). Only hashes, domains and IPs are looked up; nothing is uploaded.")
    PATH = {"sha256": "files", "domain": "domains", "ip": "ip_addresses"}
    GUI = {"sha256": "file", "domain": "domain", "ip": "ip-address"}
    STATS = ("malicious", "suspicious", "undetected", "harmless", "timeout", "type-unsupported", "failure")

    def gui(self, ind):
        return f"https://www.virustotal.com/gui/{self.GUI[ind['type']]}/{quote(ind['value'], safe=':')}"

    def build(self, ind, api_key):
        return {"method": "GET", "url": f"https://{self.host}/api/v3/{self.PATH[ind['type']]}/{quote(ind['value'], safe=':')}",
                "headers": self._headers(api_key), "body": None, "fields": {}}

    def parse(self, ind, status, payload):
        what = {"sha256": "file", "domain": "domain", "ip": "IP address"}[ind["type"]]
        if status == 404:
            return result("not_found", UNKNOWN, {"known": False, "note": ABSENCE_NOTE},
                          source(self.gui(ind), f"VirusTotal: no {what} report for {ind['value']}",
                                 f"VirusTotal returned NotFound for this {what}. {ABSENCE_NOTE}"))
        if status != 200 or not isinstance(payload, dict):
            return None
        data = payload.get("data")
        attrs = data.get("attributes") if isinstance(data, dict) else None
        if not isinstance(attrs, dict):
            return failure("bad_response", "VirusTotal response has no data.attributes object")
        rid = data.get("id")
        if isinstance(rid, str) and rid.lower() != ind["value"].lower():
            return failure("response_mismatch", "VirusTotal returned a report for a different object")
        raw_stats = attrs.get("last_analysis_stats") if isinstance(attrs.get("last_analysis_stats"), dict) else {}
        stats = {}
        for k in self.STATS:
            n = as_int(raw_stats.get(k), 0, 10000)
            if n is not None:
                stats[k] = n
        total = sum(stats.values())
        mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
        assessment = UNKNOWN if not stats else (FLAGGED if mal + sus > 0 else NOT_FLAGGED)
        analysed = epoch_iso(attrs.get("last_analysis_date"))
        summary = {"known": True, "last_analysis_stats": stats, "engines_total": total, "malicious": mal, "suspicious": sus,
                   "last_analysis_at": analysed, "reputation": as_int(attrs.get("reputation"), -10 ** 6, 10 ** 6)}
        extra = ""
        if ind["type"] == "sha256":
            ptc = attrs.get("popular_threat_classification")
            label = ptc.get("suggested_threat_label") if isinstance(ptc, dict) else None
            summary.update({"meaningful_name": clean(attrs.get("meaningful_name"), 200) if isinstance(attrs.get("meaningful_name"), str) else None,
                            "type_description": clean(attrs.get("type_description"), 80) if isinstance(attrs.get("type_description"), str) else None,
                            "size": as_int(attrs.get("size")), "threat_label": clean(label, 120) if isinstance(label, str) else None,
                            "first_submission_at": epoch_iso(attrs.get("first_submission_date")),
                            "names_count": len(attrs["names"]) if isinstance(attrs.get("names"), list) else None})
            if summary["meaningful_name"]:
                extra += f" Most common submitted name (unverified): {summary['meaningful_name']}."
            if summary["threat_label"]:
                extra += f" Suggested threat label: {summary['threat_label']}."
        elif ind["type"] == "domain":
            cats = attrs.get("categories") if isinstance(attrs.get("categories"), dict) else {}
            summary["categories"] = sorted({clean(c, 60) for c in list(cats.values())[:20] if isinstance(c, str)})[:10]
        else:
            summary.update({"as_owner": clean(attrs.get("as_owner"), 120) if isinstance(attrs.get("as_owner"), str) else None,
                            "asn": as_int(attrs.get("asn")),
                            "country": clean(attrs.get("country"), 8) if isinstance(attrs.get("country"), str) else None,
                            "network": clean(attrs.get("network"), 60) if isinstance(attrs.get("network"), str) else None})
        if stats:
            excerpt = (f"VirusTotal last analysis{f' ({analysed})' if analysed else ''}: {mal} malicious, {sus} suspicious, "
                       f"{stats.get('undetected', 0)} undetected, {stats.get('harmless', 0)} harmless of {total} engine results.")
        else:
            excerpt = "VirusTotal has a record but no engine analysis results."
        return result("ok", assessment, summary,
                      source(self.gui(ind), f"VirusTotal {what} report for {ind['value']}", excerpt + extra, analysed))


class MalwareBazaar(RemoteProvider):
    id, name, host = "malwarebazaar", "MalwareBazaar (abuse.ch)", "mb-api.abuse.ch"
    indicator_types = ("sha256",)
    auth_header = "Auth-Key"
    adapter_version = "mb-v1.1"
    terms_note = ("abuse.ch MalwareBazaar API (Auth-Key from abuse.ch authentication portal). Only the SHA-256 is sent "
                  "(query=get_info); samples are never downloaded or uploaded. Data is community-submitted (CC0 per abuse.ch); "
                  "a listing means someone submitted the file as malware, not that it is verified malicious.")

    def build(self, ind, api_key):
        return self._form(ind, api_key, "/api/v1/", {"query": "get_info", "hash": ind["value"]})

    def parse(self, ind, status, payload):
        page = f"https://bazaar.abuse.ch/sample/{ind['value']}/"
        if status != 200 or not isinstance(payload, dict):
            return None
        qs = payload.get("query_status")
        if qs in ("hash_not_found", "no_results"):
            return result("not_found", UNKNOWN, {"known": False, "note": ABSENCE_NOTE},
                          source(page, f"MalwareBazaar: no sample {ind['value']}",
                                 f"MalwareBazaar has no sample with this SHA-256. {ABSENCE_NOTE}"))
        if qs != "ok":
            return _abusech_status(qs)
        data = payload.get("data")
        entry = data[0] if isinstance(data, list) and data and isinstance(data[0], dict) else None
        if entry is None:
            return failure("bad_response", "MalwareBazaar response has no data entry")
        if str(entry.get("sha256_hash", "")).lower() != ind["value"]:
            return failure("response_mismatch", "MalwareBazaar returned a different sample")
        first = text_iso(entry.get("first_seen"))
        summary = {"known": True, "first_seen": first, "last_seen": text_iso(entry.get("last_seen")),
                   "signature": clean(entry.get("signature"), 120) if isinstance(entry.get("signature"), str) else None,
                   "file_type": clean(entry.get("file_type"), 40) if isinstance(entry.get("file_type"), str) else None,
                   "file_size": as_int(entry.get("file_size")),
                   "reported_file_name": clean(entry.get("file_name"), 200) if isinstance(entry.get("file_name"), str) else None,
                   "tags": str_list(entry.get("tags")),
                   "delivery_method": clean(entry.get("delivery_method"), 60) if isinstance(entry.get("delivery_method"), str) else None}
        parts = ["MalwareBazaar lists this SHA-256 as a submitted malware sample" + (f" (first seen {first})." if first else ".")]
        if summary["signature"]:
            parts.append(f"Signature: {summary['signature']}.")
        if summary["tags"]:
            parts.append("Tags: " + ", ".join(summary["tags"][:8]) + ".")
        if summary["reported_file_name"]:
            parts.append(f"Reported file name (unverified): {summary['reported_file_name']}.")
        excerpt = " ".join(parts)
        return result("ok", FLAGGED, summary, source(page, f"MalwareBazaar sample {ind['value']}", excerpt, first))


def _abusech_status(qs):
    q = clean(qs, 60) if isinstance(qs, str) else None
    if q and ("auth" in q or "key" in q):
        return failure("provider_auth_failed", "provider rejected the API key")
    if q and q.startswith(("illegal", "invalid", "no_")):
        return failure("provider_rejected_indicator", f"provider rejected the indicator ({q})")
    return failure("provider_error", f"provider returned query_status {q!r}")


class URLhaus(RemoteProvider):
    id, name, host = "urlhaus", "URLhaus (abuse.ch)", "urlhaus-api.abuse.ch"
    indicator_types = ("domain", "ip", "url")
    auth_header = "Auth-Key"
    adapter_version = "uh-v1.1"
    terms_note = ("abuse.ch URLhaus API (Auth-Key). Host lookups send only the domain/IP; full-URL lookups send the URL "
                  "(userinfo, fragment, path parameters and non-allow-listed query parameters stripped) only when "
                  "explicitly selected. Listed URLs are never visited. "
                  "A host listing can reflect one compromised path on shared hosting/CDN, not the whole host.")
    REF = re.compile(r"^https://urlhaus\.abuse\.ch/(?:url/\d{1,12}|host/[A-Za-z0-9.:\[\]-]{1,260})/\Z")

    def build(self, ind, api_key):
        if ind["type"] == "url":
            return self._form(ind, api_key, "/v1/url/", {"url": ind["value"]})
        return self._form(ind, api_key, "/v1/host/", {"host": ind["value"]})

    def _ref(self, v, ind):
        if isinstance(v, str) and self.REF.match(v):
            return v
        return f"https://urlhaus.abuse.ch/host/{ind['value']}/" if ind["type"] != "url" else None

    def parse(self, ind, status, payload):
        if status != 200 or not isinstance(payload, dict):
            return None
        qs = payload.get("query_status")
        label = "URL" if ind["type"] == "url" else "host"
        shown = defang_url(ind["value"]) if ind["type"] == "url" else ind["value"]
        if qs == "no_results":
            return result("not_found", UNKNOWN, {"known": False, "note": ABSENCE_NOTE},
                          source(self._ref(None, ind), f"URLhaus: no {label} entry for {shown}",
                                 f"URLhaus has no entry for this {label}. {ABSENCE_NOTE}"))
        if qs != "ok":
            return _abusech_status(qs)
        bl = payload.get("blacklists") if isinstance(payload.get("blacklists"), dict) else {}
        blacklists = {clean(k, 40): clean(v, 40) for k, v in list(bl.items())[:5] if isinstance(k, str) and isinstance(v, str)}
        ref = self._ref(payload.get("urlhaus_reference"), ind)
        if ind["type"] == "url":
            added = text_iso(payload.get("date_added"))
            summary = {"known": True, "url_status": clean(payload.get("url_status"), 20) if isinstance(payload.get("url_status"), str) else None,
                       "threat": clean(payload.get("threat"), 60) if isinstance(payload.get("threat"), str) else None,
                       "date_added": added, "last_online": text_iso(payload.get("last_online")), "tags": str_list(payload.get("tags")),
                       "payload_count": len(payload["payloads"]) if isinstance(payload.get("payloads"), list) else 0,
                       "blacklists": blacklists}
            excerpt = (f"URLhaus lists this URL as malware-distributing (status {summary['url_status']}, threat {summary['threat']}"
                       f"{f', added {added}' if added else ''}).")
            return result("ok", FLAGGED, summary, source(ref, f"URLhaus URL entry {shown}", excerpt, added))
        urls = payload.get("urls") if isinstance(payload.get("urls"), list) else []
        urls = [u for u in urls if isinstance(u, dict)]
        count = as_int(payload.get("url_count"))
        count = len(urls) if count is None else count
        online = sum(1 for u in urls if u.get("url_status") == "online")
        first = text_iso(payload.get("firstseen"))
        summary = {"known": True, "url_count": count, "online_count": online, "first_seen": first, "blacklists": blacklists,
                   "threats": sorted({clean(u.get("threat"), 60) for u in urls if isinstance(u.get("threat"), str)})[:10],
                   "tags": str_list([t for u in urls for t in (u.get("tags") or []) if isinstance(t, str)]),
                   "sample_urls_defanged": [defang_url(u.get("url")) for u in urls[:5] if isinstance(u.get("url"), str)]}
        excerpt = (f"URLhaus lists {count} malware URL(s) on this host ({online} reported online)"
                   f"{f', first seen {first}' if first else ''}. Shared hosting/CDN hosts can be listed for a single path.")
        return result("ok", FLAGGED if count else UNKNOWN, summary, source(ref, f"URLhaus host entry {shown}", excerpt, first))


class AbuseIPDB(RemoteProvider):
    id, name, host = "abuseipdb", "AbuseIPDB", "api.abuseipdb.com"
    indicator_types = ("ip",)
    auth_header = "Key"
    adapter_version = "aipdb-v2.1"
    max_age_days = 90
    flag_score = 25
    terms_note = ("AbuseIPDB API v2 /check (free tier documented as 1,000 checks/day). Only the IP address is sent. "
                  "Reports are crowd-sourced; a score reflects abuse reports about the address (often shared, NATed or "
                  "CDN infrastructure), not compromise of this machine.")

    def build(self, ind, api_key):
        q = urlencode({"ipAddress": ind["value"], "maxAgeInDays": str(self.max_age_days)})
        return {"method": "GET", "url": f"https://{self.host}/api/v2/check?{q}", "headers": self._headers(api_key),
                "body": None, "fields": {}}

    def parse(self, ind, status, payload):
        page = f"https://www.abuseipdb.com/check/{quote(ind['value'], safe=':')}"
        if status == 422:
            return failure("provider_rejected_indicator", "AbuseIPDB rejected the IP address")
        if status != 200 or not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            return None
        d = payload["data"]
        if isinstance(d.get("ipAddress"), str) and d["ipAddress"] != ind["value"]:
            return failure("response_mismatch", "AbuseIPDB returned a different address")
        score, reports = as_int(d.get("abuseConfidenceScore"), 0, 100), as_int(d.get("totalReports"))
        last = text_iso(d.get("lastReportedAt"))
        summary = {"known": True, "abuse_confidence_score": score, "total_reports": reports,
                   "distinct_reporters": as_int(d.get("numDistinctUsers")), "last_reported_at": last,
                   "is_whitelisted": d.get("isWhitelisted") if isinstance(d.get("isWhitelisted"), bool) else None,
                   "is_tor": d.get("isTor") if isinstance(d.get("isTor"), bool) else None,
                   "usage_type": clean(d.get("usageType"), 60) if isinstance(d.get("usageType"), str) else None,
                   "isp": clean(d.get("isp"), 120) if isinstance(d.get("isp"), str) else None,
                   "country": clean(d.get("countryCode"), 8) if isinstance(d.get("countryCode"), str) else None,
                   "max_age_days": self.max_age_days, "flag_threshold": self.flag_score}
        if score is None:
            assessment = UNKNOWN
        elif score >= self.flag_score:
            assessment = FLAGGED
        elif score == 0 and not reports:
            assessment = NOT_FLAGGED
        else:
            assessment = UNKNOWN
        excerpt = (f"AbuseIPDB abuse confidence {score}/100 from {reports} report(s) in the last {self.max_age_days} days"
                   f"{f', last reported {last}' if last else ''}. Usage type: {summary['usage_type']}; ISP: {summary['isp']}. "
                   "IP reputation and shared/CDN infrastructure are not proof of compromise.")
        return result("ok", assessment, summary, source(page, f"AbuseIPDB report for {ind['value']}", excerpt, last))


class AutorunsVT(Provider):
    """Local, no-network provider: the VirusTotal ratio autorunsc reported in Sentinel's last autoruns scan."""
    id, name = "autoruns_vt", "Autoruns VirusTotal column (local)"
    locality = "local"
    indicator_types = ("sha256",)
    requires_credential = False
    adapter_version = "autoruns-1"
    terms_note = ("Reads the last autoruns scan result (autorunsc -vt, run by the user from the legacy dashboard). "
                  "No request is made here; the ratio is as old as that scan.")
    RATIO = re.compile(r"^\s*(\d+)\s*\|\s*(\d+)")

    def lookup(self, raw, ind, finished_at):
        """``raw`` = ``LegacyBridge.module_raw("autoruns")``; ``finished_at`` = that scan's UTC finish time."""
        if not isinstance(raw, dict) or raw.get("status") != "done" or not isinstance(raw.get("table"), dict):
            return result("unconfigured", UNKNOWN, {}, None,
                          {"code": "no_scan", "message": "no completed autoruns scan is available (run the Autoruns module)"})
        table = raw["table"]
        cols = table.get("columns") or []
        if "SHA-256" not in cols or "VT detection" not in cols:
            return failure("bad_scan", "autoruns scan has no SHA-256 / VT detection columns")
        hi, vi = cols.index("SHA-256"), cols.index("VT detection")
        ei = cols.index("Entry") if "Entry" in cols else None
        entries = []
        for row in table.get("rows") or []:
            cells = row.get("cells") if isinstance(row, dict) else None
            if not isinstance(cells, list) or len(cells) <= max(hi, vi):
                continue
            if str(cells[hi]).strip().lower() == ind["value"]:
                entries.append({"entry": clean(cells[ei], 120) if ei is not None and ei < len(cells) else None,
                                "vt_detection": clean(cells[vi], 60)})
        when = f"autoruns scan finished {finished_at}" if finished_at else "autoruns scan (finish time unknown)"
        if not entries:
            return result("not_found", UNKNOWN, {"known": False, "scan_finished_at": finished_at,
                                                 "note": "Hash is not among this scan's autostart entries (Microsoft-signed entries are hidden by -m). " + ABSENCE_NOTE},
                          source(None, f"Sentinel {when}: hash not listed", "The SHA-256 does not appear in the last autoruns scan. "
                                 + ABSENCE_NOTE, finished_at))
        ratios = []
        for e in entries:
            m = self.RATIO.match(e["vt_detection"] or "")
            ratios.append((int(m.group(1)), int(m.group(2))) if m else None)
        known = [r for r in ratios if r]
        if any(p > 0 for p, _ in known):
            assessment = FLAGGED
        elif known and len(known) == len(ratios):
            assessment = NOT_FLAGGED
        else:
            assessment = UNKNOWN
        best = max(known, key=lambda r: r[0]) if known else None
        summary = {"known": True, "scan_finished_at": finished_at, "vt_positives": best[0] if best else None,
                   "vt_total": best[1] if best else None, "entries": entries[:10], "entry_count": len(entries),
                   "reported_by": "autorunsc -vt"}
        vt = f"{best[0]}/{best[1]} engines" if best else f"'{entries[0]['vt_detection']}'"
        excerpt = (f"autorunsc reported VirusTotal detection {vt} for this SHA-256 in the {when} "
                   f"({len(entries)} autostart entr{'y' if len(entries) == 1 else 'ies'}). The ratio is as of that scan.")
        return result("ok", assessment, summary, source(None, f"Sentinel {when}: autorunsc VirusTotal ratio", excerpt, finished_at))


class GeminiSearch(RemoteProvider):
    """Web research through a separate search-grounded model (Gemini ``google_search`` tool).

    Sends only the normalized query (a fixed instruction plus the user's text or a SHA-256), never evidence, paths or
    files. The reply is a model-written summary of web pages: it is stored as an ``external_claim`` source, never as a
    verdict (assessment stays ``unknown``). Provider-supplied links are dropped (they are redirect URLs).
    """
    id, name, host = "general_search", "Web search (Gemini)", "generativelanguage.googleapis.com"
    indicator_types = ("text", "sha256")
    auth_header = "x-goog-api-key"
    adapter_version = "gemini-search-1"
    max_bytes = 512 * 1024
    timeout_s = 60.0
    MODEL = "gemini-2.5-flash"
    INSTRUCTION = ("Using web search, say in at most 6 sentences what the following software, file name or file hash is: "
                   "the product and publisher, whether it is legitimate, potentially unwanted or known malware, and "
                   "what the sources say. If you find nothing reliable, say so. Query: ")
    terms_note = ("Google Gemini API with the Google Search grounding tool (API key from Google AI Studio; paid tiers "
                  "bill per grounded prompt). Only the query text or SHA-256 is sent; the answer is a model summary of "
                  "web pages and may be wrong.")

    def build(self, ind, api_key):
        body = {"contents": [{"parts": [{"text": self.INSTRUCTION + ind["value"]}]}], "tools": [{"google_search": {}}],
                "generationConfig": {"temperature": 0, "maxOutputTokens": 800}}
        h = self._headers(api_key)
        h["Content-Type"] = "application/json"
        return {"method": "POST", "url": f"https://{self.host}/v1beta/models/{self.MODEL}:generateContent", "headers": h,
                "body": json.dumps(body, separators=(",", ":")).encode("utf-8"), "fields": {"query": ind["value"], "tool": "google_search"}}

    def parse(self, ind, status, payload):
        if status != 200 or not isinstance(payload, dict):
            return None
        cands = payload.get("candidates")
        cand = cands[0] if isinstance(cands, list) and cands and isinstance(cands[0], dict) else None
        if cand is None:
            return failure("bad_response", "Gemini returned no candidate answer (the prompt may have been blocked)")
        content = cand.get("content") if isinstance(cand.get("content"), dict) else {}
        parts = content.get("parts") if isinstance(content.get("parts"), list) else []
        text = " ".join(p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)).strip()
        meta = cand.get("groundingMetadata") if isinstance(cand.get("groundingMetadata"), dict) else {}
        queries = str_list(meta.get("webSearchQueries"), 5, 120)
        sites = []
        for chunk in meta.get("groundingChunks") if isinstance(meta.get("groundingChunks"), list) else []:
            web = chunk.get("web") if isinstance(chunk, dict) and isinstance(chunk.get("web"), dict) else {}
            title = clean(web.get("title"), 80) if isinstance(web.get("title"), str) else None
            if title and title not in sites and len(sites) < 8:
                sites.append(title)
        title = f"Web search (Gemini): {clean(ind['value'], 100)}"
        if not text:
            return result("not_found", UNKNOWN, {"known": False, "note": "Gemini returned no answer text. " + ABSENCE_NOTE},
                          source(None, title, "Gemini returned no answer. " + ABSENCE_NOTE))
        grounded = bool(sites)
        summary = {"answer": clean(text, 1500), "search_queries": queries, "cited_sites": sites, "grounded": grounded}
        excerpt = clean(text, EXCERPT_MAX - 120) + (" Cited sites: " + ", ".join(sites) + "." if grounded else
                                                    " No web sources were cited, so this answer is not backed by a search result.")
        return result("ok", UNKNOWN, summary, source(None, title, excerpt))


REMOTE = (VirusTotal(), MalwareBazaar(), URLhaus(), AbuseIPDB(), GeminiSearch())
LOCAL = (AutorunsVT(),)
ALL = {p.id: p for p in (*REMOTE, *LOCAL)}
PROVIDER_HOSTS = frozenset(p.host for p in REMOTE)
