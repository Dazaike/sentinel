"""Local artifact registration: a regular local file bound to a SHA-256 identity. No persistent binary copies.

Accepted paths are absolute drive-letter paths that resolve to themselves (no links, junctions, 8.3 short
names, ``..``/``.`` segments, trailing dots/spaces, alternate data streams, device names, UNC or ``\\\\?\\``
/ ``\\\\.\\`` prefixes). Identity = (sha256, size, file id); ``revalidate``/``read_verified`` re-hash before use.
"""
import hashlib
import os
import re
import stat

from .errors import ApiError, ArtifactChanged, NotFound, ValidationFailed
from .util import SCHEMA_VERSION, iso, new_id

CHUNK = 1 << 20
HEAD = 4096
DEFAULT_MAX_BYTES = 512 * 1024 * 1024
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
RESERVED = re.compile(r"(?i)^(con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$")
BAD_CHARS = re.compile(r'[<>"|?*\x00-\x1f]')
SCRIPT_EXT = {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".py", ".sh"}
ARCHIVE_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x1f\x8b", b"MSCF", b"BZh", b"\xfd7zXZ\x00")


def _reject(reason, message):
    raise ValidationFailed(message, [{"path": "$.path", "code": reason, "message": message}])


def check_path(path, roots=None):
    """Return the normalized absolute path or raise ValidationFailed (details.errors[0].code = reason)."""
    if not isinstance(path, str) or not path or len(path) > 1024:
        _reject("invalid_path", "path must be a non-empty string of at most 1024 characters")
    p = path.replace("/", "\\")
    if p.startswith("\\\\?\\") or p.startswith("\\\\.\\") or p.startswith("\\??\\"):
        _reject("device_path", "device and extended-length paths are not accepted")
    if p.startswith("\\\\"):
        _reject("unc_path", "network (UNC) paths are not accepted")
    if not re.match(r"^[A-Za-z]:\\", p):
        _reject("not_absolute", "path must be an absolute local path such as C:\\folder\\file.exe")
    if ":" in p[2:]:
        _reject("alternate_data_stream", "alternate data streams are not accepted")
    if BAD_CHARS.search(p):
        _reject("invalid_path", "path contains characters that are not valid in Windows file names")
    parts = p[3:].split("\\")
    for part in parts:
        if part in ("", ".", ".."):
            _reject("ambiguous_path", "path must not contain empty, '.' or '..' segments")
        if part.endswith(".") or part.endswith(" ") or part.startswith(" "):
            _reject("ambiguous_path", "path segments must not start with a space or end with a dot or space")
        if RESERVED.match(part):
            _reject("device_path", "reserved device names are not accepted")
    p = p[0].upper() + p[1:]
    if roots:
        key = os.path.normcase(p)
        if not any(key == os.path.normcase(r) or key.startswith(os.path.normcase(r).rstrip("\\") + "\\") for r in roots):
            _reject("out_of_scope", "path is outside the permitted artifact roots")
    return p


def _stat_regular(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise NotFound("file") from None
    except OSError:
        _reject("unreadable", "file cannot be accessed")
    if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT):
        _reject("link", "symbolic links and reparse points are not accepted")
    if stat.S_ISDIR(st.st_mode):
        _reject("directory", "path is a directory")
    if not stat.S_ISREG(st.st_mode):
        _reject("not_regular_file", "path is not a regular file")
    real = os.path.realpath(path)
    if os.path.normcase(real) != os.path.normcase(path):
        _reject("ambiguous_path", "path resolves to a different location (link, junction or short name)")
    return st


def file_id(st):
    return f"{st.st_dev:x}-{st.st_ino:x}"


def sniff(head, name):
    if head[:2] == b"MZ":
        if len(head) >= 0x40:
            off = int.from_bytes(head[0x3C:0x40], "little")
            if off + 4 <= len(head) and head[off:off + 4] == b"PE\x00\x00":
                return "pe"
        return "unknown"
    if head[:4] == b"\x7fELF":
        return "elf"
    if any(head.startswith(m) for m in ARCHIVE_MAGIC):
        return "archive"
    if head.startswith(b"#!") or os.path.splitext(name)[1].lower() in SCRIPT_EXT:
        return "script"
    return "unknown"


def safe_display_name(path):
    name = os.path.basename(path)
    name = re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "", name)  # control and bidi-override characters
    return name[:255] or "?"


UPLOAD_NAME_BAD = re.compile(r'[<>:"/\\|?*\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]')


def safe_upload_name(name):
    """A file name that ``check_path`` accepts: no separators, controls, bidi overrides, reserved device names or
    trailing dots/spaces."""
    name = UPLOAD_NAME_BAD.sub("_", os.path.basename(str(name or "").replace("\\", "/"))).strip(" .")[:100].strip(" .")
    if not name or RESERVED.match(name):
        name = "_" + name if name else "sample.bin"
    return name


class ArtifactService:
    def __init__(self, db, clock, audit, *, max_bytes=DEFAULT_MAX_BYTES, roots=None):
        self.db, self.clock, self.audit = db, clock, audit
        self.max_bytes, self.roots = max_bytes, roots

    def _hash(self, path, st_before, max_bytes):
        h = hashlib.sha256()
        size = 0
        head = b""
        try:
            fh = open(path, "rb")  # noqa: SIM115
        except FileNotFoundError:
            raise NotFound("file") from None
        except OSError:
            _reject("unreadable", "file cannot be opened")
        with fh:
            st = os.fstat(fh.fileno())
            if file_id(st) != file_id(st_before):
                raise ApiError("conflict", "file was replaced while it was being opened")
            if st.st_size > max_bytes:
                raise ApiError("payload_too_large", f"file is larger than the {max_bytes}-byte limit",
                               details={"size": st.st_size, "max_bytes": max_bytes})
            while True:
                chunk = fh.read(CHUNK)
                if not chunk:
                    break
                if not head:
                    head = chunk[:HEAD]
                size += len(chunk)
                if size > max_bytes:
                    raise ApiError("payload_too_large", f"file is larger than the {max_bytes}-byte limit")
                h.update(chunk)
        return h.hexdigest(), size, head, st

    def register(self, path, *, actor="user", request_id=None):
        p = check_path(path, self.roots)
        st0 = _stat_regular(p)
        sha, size, head, st = self._hash(p, st0, self.max_bytes)
        fid, now = file_id(st), iso(self.clock.now())
        with self.db.transaction() as conn:
            row = conn.execute("SELECT id FROM artifacts WHERE path_key = ? AND sha256 = ? AND file_id = ?",
                               (os.path.normcase(p), sha, fid)).fetchone()
            if row:
                aid = row[0]
                conn.execute("UPDATE artifacts SET status='valid', mtime_ns=?, last_verified_at=? WHERE id=?",
                             (st.st_mtime_ns, now, aid))
            else:
                aid = new_id("art")
                conn.execute("INSERT INTO artifacts(id, schema_version, path, path_key, display_name, sha256, size, format, mtime_ns,"
                             " file_id, status, registered_at, last_verified_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             (aid, SCHEMA_VERSION, p, os.path.normcase(p), safe_display_name(p), sha, size,
                              sniff(head, p), st.st_mtime_ns, fid, "valid", now, now))
                self.audit.record("artifact", "artifact.register", actor=actor, target=aid, request_id=request_id,
                                  details={"sha256": sha, "size": size})
        return self.get(aid)

    def _row(self, aid):
        row = self.db.query_one("SELECT * FROM artifacts WHERE id = ?", (aid,))
        if not row:
            raise NotFound("artifact")
        return row

    def get(self, aid):
        return self._out(self._row(aid))

    def list(self, *, sha256=None, limit=50, offset=0):
        where, params = ("WHERE sha256 = ?", [sha256]) if sha256 else ("", [])
        total = self.db.scalar(f"SELECT COUNT(*) FROM artifacts {where}", params)
        rows = self.db.query(f"SELECT * FROM artifacts {where} ORDER BY registered_at DESC, id LIMIT ? OFFSET ?", [*params, limit, offset])
        return [self._out(r) for r in rows], total

    def _mark(self, aid, status, reason):
        self.db.execute("UPDATE artifacts SET status = ?, last_verified_at = ? WHERE id = ?", (status, iso(self.clock.now()), aid))
        self.audit.record("artifact", "artifact.changed", outcome="changed", target=aid, details={"reason": reason})
        return ArtifactChanged(aid, reason)

    def revalidate(self, aid):
        """Re-hash the file; return the artifact if its identity still holds, else mark it and raise ArtifactChanged."""
        row = self._row(aid)
        try:
            p = check_path(row["path"], self.roots)
            st0 = _stat_regular(p)
            sha, size, _, st = self._hash(p, st0, max(self.max_bytes, row["size"]))
        except NotFound:
            raise self._mark(aid, "missing", "missing") from None
        except ApiError as e:
            raise self._mark(aid, "changed", e.details.get("errors", [{}])[0].get("code") or e.code) from None
        if file_id(st) != row["file_id"]:
            raise self._mark(aid, "changed", "file_replaced")
        if sha != row["sha256"] or size != row["size"]:
            raise self._mark(aid, "changed", "content_changed")
        self.db.execute("UPDATE artifacts SET status='valid', mtime_ns=?, last_verified_at=? WHERE id=?",
                        (st.st_mtime_ns, iso(self.clock.now()), aid))
        return self.get(aid)

    def read_verified(self, aid, max_bytes):
        """Return the file's bytes only if they hash to the registered identity (else ArtifactChanged)."""
        row = self._row(aid)
        if row["size"] > max_bytes:
            raise ApiError("payload_too_large", f"artifact is larger than the {max_bytes}-byte read limit",
                           details={"size": row["size"], "max_bytes": max_bytes})
        try:
            p = check_path(row["path"], self.roots)
            st0 = _stat_regular(p)
            with open(p, "rb") as fh:
                st = os.fstat(fh.fileno())
                data = fh.read(max_bytes + 1)
        except NotFound:
            raise self._mark(aid, "missing", "missing") from None
        except (ApiError, OSError):
            raise self._mark(aid, "changed", "unreadable") from None
        if file_id(st) != row["file_id"] or file_id(st0) != row["file_id"]:
            raise self._mark(aid, "changed", "file_replaced")
        if len(data) != row["size"] or hashlib.sha256(data).hexdigest() != row["sha256"]:
            raise self._mark(aid, "changed", "content_changed")
        return data

    @staticmethod
    def _out(r):
        limitations = ["File identity is not runtime identity: a registered file says nothing about which process loaded it.",
                       "Signature observations are supplied by static analysis, not by registration."]
        if r["status"] != "valid":
            limitations.insert(0, f"Artifact is {r['status']}: the file no longer matches its registered identity.")
        return {"schema_version": r["schema_version"], "id": r["id"], "sha256": r["sha256"], "size": r["size"],
                "format": r["format"], "display_name": r["display_name"], "path": r["path"], "status": r["status"],
                "registered_identity": {"sha256": r["sha256"], "size": r["size"], "file_id": r["file_id"],
                                        "mtime_ns": r["mtime_ns"]},
                "signature": None, "registered_at": r["registered_at"], "last_verified_at": r["last_verified_at"],
                "limitations": limitations,
                "provenance": {"source": "sentinel.artifacts", "tool": "sentinel.foundation", "tool_version": "1",
                               "collected_at": r["last_verified_at"]}}

    def ingest_upload(self, upload_dir, name, write_body, *, actor="user", request_id=None):
        """Store an uploaded file as ``<upload_dir>/<sha256[:16]>/<safe name>`` (streamed, hashed on the way in) and
        register it. ``write_body(fp)`` writes the bytes. The copy is never executed by Sentinel itself; the sandbox
        stages its own verified copy."""
        import secrets
        os.makedirs(upload_dir, exist_ok=True)
        tmp = os.path.join(upload_dir, f".incoming-{secrets.token_hex(8)}")
        try:
            with open(tmp, "wb") as fp:
                write_body(fp)
            h = hashlib.sha256()
            with open(tmp, "rb") as fp:
                for chunk in iter(lambda: fp.read(CHUNK), b""):
                    h.update(chunk)
            sha = h.hexdigest()
            dest_dir = os.path.join(upload_dir, sha[:16])
            os.makedirs(dest_dir, exist_ok=True)
            dest = os.path.join(dest_dir, safe_upload_name(name))
            if os.path.exists(dest):
                os.remove(tmp)
            else:
                os.replace(tmp, dest)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        art = self.register(os.path.abspath(dest), actor=actor, request_id=request_id)
        self.audit.record("artifact", "artifact.upload", actor=actor, target=art["id"], request_id=request_id,
                          details={"sha256": art["sha256"], "size": art["size"]})
        return art
