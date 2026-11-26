"""Explicit, additive ranking of the files in a folder scan.

A file's score is the sum of the factors below that apply to it; every factor says what it is, how many points it adds
and which observation it came from, so a rank can always be explained. The score orders files for review; it is NOT
a verdict, and a score of 0 means "nothing in what was examined stood out", never "clean".

| factor                 | points | applies when |
|------------------------|--------|--------------|
| intel_flagged          | +6     | the last Autoruns scan (VirusTotal column) lists this SHA-256 with detections |
| signature_invalid      | +5     | Authenticode signature present but does not validate |
| bidi_name              | +4     | the file name contains right-to-left override style control characters |
| disguised_extension    | +4     | PE content with a document/image/archive/media extension |
| double_extension       | +3     | name like invoice.pdf.exe |
| capability:<category>  | +1..4  | a medium/high-confidence imported, referenced or observed capability (cap +8 in total) |
| packed                 | +3 / +2 | static analysis suspects packing (high confidence +3, otherwise +2) |
| high_entropy           | +2     | whole-file entropy >= 7.2 or a section >= 7.4 |
| malformed_pe           | +2     | the file claims to be a PE but its structure does not parse |
| unsigned               | +2     | executable with no Authenticode signature |
| unusual_extension      | +1     | PE content under an extension that is neither exe, dll, sys, scr, cpl nor ocx |
| signature_unverified   | +1     | Windows could not verify the signature (not the same as unsigned) |
| network_indicators     | +1     | URLs or IP addresses found in strings |
| staging_location       | +1     | executable or script under Temp, AppData, Downloads, ProgramData or Public |
| script_file            | +1     | a script (contents are not analysed) |

Bands: ``high`` >= 8, ``medium`` >= 4, ``low`` >= 1, ``none`` = 0.
"""
import re

BANDS = (("high", 8), ("medium", 4), ("low", 1))
EXEC_EXT = frozenset({".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".drv", ".efi", ".mui"})
DOC_EXT = frozenset({".txt", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".jpg", ".jpeg", ".png", ".gif",
                     ".bmp", ".mp3", ".mp4", ".avi", ".mov", ".zip", ".rar", ".7z", ".csv", ".log", ".ini", ".json", ".xml", ".html"})
SCRIPT_EXT = frozenset({".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".py", ".sh"})
DOUBLE_EXT = re.compile(r"(?i)\.(?:doc|docx|pdf|xls|xlsx|txt|jpg|jpeg|png|gif|zip|rar|mp3|mp4|ppt|pptx|rtf)\s*\.(?:exe|scr|com|bat|cmd|js|vbs|ps1|lnk|hta|jar)$")
STAGING = re.compile(r"(?i)\\(?:appdata|temp|downloads|programdata|users\\public)\\")
CAP_POINTS = {"injection": 4, "credential_access": 4, "keyboard_monitoring": 3, "privilege": 2, "persistence": 2, "screen_capture": 2,
              "process_creation": 1, "network": 1, "cryptography": 1}
CAP_TOTAL = 8
CAP_BASES = ("imported", "referenced", "observed")


def band_of(score):
    return next((name for name, floor in BANDS if score >= floor), "none")


def _f(fid, points, label, evidence=None):
    return {"id": fid, "points": points, "label": label, "evidence": evidence or {}}


def score_file(info):
    """``info``: kind, name, path, ext, bidi_name, static (dict or None), intel (dict or None). Returns ``(score, factors)``."""
    kind, name, ext = info["kind"], info["name"], (info.get("ext") or "").lower()
    st, intel = info.get("static") or {}, info.get("intel") or {}
    src = {"static_id": st.get("static_id")} if st.get("static_id") else {}
    out = []
    if intel.get("flagged"):
        out.append(_f("intel_flagged", 6, f"The last Autoruns scan lists this file's SHA-256 with VirusTotal detections ({intel.get('vt') or 'count unknown'}).",
                      {"source": "intel autoruns_vt", "vt": intel.get("vt")}))
    sig = (st.get("signature") or {}).get("status")
    if sig == "invalid":
        out.append(_f("signature_invalid", 5, "An Authenticode signature is present but does not validate (it may use an untrusted root).",
                      {**src, "field": "signature.status", "value": sig}))
    if info.get("bidi_name"):
        out.append(_f("bidi_name", 4, "The file name contains text-direction control characters, a trick used to disguise extensions.",
                      {"field": "name"}))
    is_pe = kind == "pe"
    if is_pe and ext in DOC_EXT:
        out.append(_f("disguised_extension", 4, f"The content is a Windows executable but the name ends in '{ext}'.", {"field": "name"}))
    elif is_pe and ext and ext not in EXEC_EXT:
        out.append(_f("unusual_extension", 1, f"The content is a Windows executable under the unusual extension '{ext}'.", {"field": "name"}))
    if DOUBLE_EXT.search(name or ""):
        out.append(_f("double_extension", 3, "The name has a document-style extension followed by an executable one.", {"field": "name"}))
    cap_pts = 0
    for cat in sorted({c["category"] for c in st.get("capabilities") or []
                       if c.get("basis") in CAP_BASES and c.get("confidence") in ("medium", "high")}):
        pts = CAP_POINTS.get(cat, 0)
        if pts and cap_pts < CAP_TOTAL:
            pts = min(pts, CAP_TOTAL - cap_pts)
            cap_pts += pts
            names = [c["name"] for c in st["capabilities"] if c["category"] == cat][:3]
            out.append(_f(f"capability:{cat}", pts, f"Static analysis found {cat.replace('_', ' ')} capability: {', '.join(names)}. "
                          "Legitimate software uses these too.", {**src, "field": "capabilities", "category": cat}))
    pk = st.get("packing") or {}
    if pk.get("suspected"):
        out.append(_f("packed", 3 if pk.get("confidence") == "high" else 2,
                      "Static analysis suspects the file is packed or obfuscated: " + "; ".join((pk.get("reasons") or [])[:3]),
                      {**src, "field": "packing"}))
    fe, se = st.get("file_entropy"), st.get("section_entropy_max")
    if (isinstance(fe, (int, float)) and fe >= 7.2) or (isinstance(se, (int, float)) and se >= 7.4):
        out.append(_f("high_entropy", 2, f"Very high entropy (file {fe if fe is not None else '?'}, most random section "
                      f"{se if se is not None else '?'}), typical of compressed or encrypted data.", {**src, "field": "entropy"}))
    if is_pe and st.get("status") == "malformed":
        out.append(_f("malformed_pe", 2, "The file claims to be a Windows executable but its structure does not parse.", {**src, "field": "status"}))
    if is_pe and sig == "unsigned":
        out.append(_f("unsigned", 2, "No Authenticode signature (very common for small or in-house programs).", {**src, "field": "signature.status"}))
    if sig in ("unverified", "error"):
        out.append(_f("signature_unverified", 1, "Windows could not verify the signature; that is not the same as unsigned.",
                      {**src, "field": "signature.status", "value": sig}))
    if any(i.get("type") in ("url", "ip") for i in st.get("indicators") or []):
        out.append(_f("network_indicators", 1, "URLs or IP addresses appear in the file's strings (indicators only; never contacted).",
                      {**src, "field": "indicators"}))
    if kind in ("pe", "script") and STAGING.search(info.get("path") or ""):
        out.append(_f("staging_location", 1, "Located in a user-writable place where downloads and droppers often land.", {"field": "path"}))
    if kind == "script":
        out.append(_f("script_file", 1, "Scripts run code when opened; the contents were not analysed.", {"field": "kind"}))
    return sum(f["points"] for f in out), out
