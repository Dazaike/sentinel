"""Reference builds: manual registration of a user-supplied copy of an official build.

The file is registered through the foundation artifact service (identity = SHA-256 of verified bytes) and its
Authenticode signature is observed with static analysis's facility, then the bytes are re-verified. Provenance fields
are the user's assertions and are labelled as such. Official-source retrieval is not implemented: Sentinel downloads
nothing, runs no installer and never fetches URLs extracted from files.
"""
from sentinel.foundation.errors import NotFound, ValidationFailed
from sentinel.foundation.util import SCHEMA_VERSION, digest, dumps, iso, loads, new_id

ARCHES = ("x86", "x64", "arm64", "arm", "ia64", "any", "unknown")
CHANNELS = ("stable", "lts", "esr", "beta", "preview", "dev", "nightly", "canary", "insider", "other", "unknown")
TEXT = {"type": "string", "minLength": 1, "maxLength": 200, "pattern": r"^[^\x00-\x1f\x7f]+$"}
REGISTER_SCHEMA = {
    "type": "object", "required": ["path", "vendor", "product", "version", "arch", "channel"], "additionalProperties": False,
    "properties": {"path": {"type": "string", "maxLength": 1024}, "vendor": TEXT, "product": TEXT,
                   "version": {**TEXT, "maxLength": 64}, "arch": {"enum": list(ARCHES)}, "channel": {"enum": list(CHANNELS)},
                   "source_note": {"type": ["string", "null"], "maxLength": 2000}},
}
LIMITATIONS = [
    "Vendor, product, version, architecture, channel and source note are the user's assertions; Sentinel verified only "
    "the file's bytes (SHA-256) and observed its signature.",
    "A valid signature identifies the signer; it does not prove the build is the vendor's official release for this "
    "version or channel.",
    "Sentinel did not download this reference; automatic retrieval from official sources is not implemented.",
]


class References:
    def __init__(self, ctx):
        self.ctx = ctx

    def _signature(self, art):
        svc = self.ctx.services.get("staticanalysis")
        if svc is None:
            return {"status": "error", "signer": None, "observed_at": None,
                    "limitations": ["Signature check unavailable: the static analysis package is not loaded. Status is unknown."]}
        sig = svc.signature.observe(art["path"])
        self.ctx.artifacts.revalidate(art["id"])  # the check read the path: the bytes must still be the registered ones
        return sig

    def register(self, body, *, request_id=None):
        art = self.ctx.artifacts.register(body["path"], request_id=request_id)
        if art["format"] != "pe":
            raise ValidationFailed("reference must be a PE file", [{"path": "$.path", "code": "not_pe",
                                                                    "message": "only PE32/PE32+ builds can be references"}])
        prov = {"vendor": body["vendor"], "product": body["product"], "version": body["version"], "arch": body["arch"],
                "channel": body["channel"], "source_note": body.get("source_note") or None}
        pdig = digest(prov)
        sig = self._signature(art)
        existing = self.ctx.db.query_one("SELECT id FROM deep_references WHERE artifact_id = ? AND provenance_digest = ?",
                                         (art["id"], pdig))
        if existing:
            self.ctx.db.execute("UPDATE deep_references SET signature = ? WHERE id = ?", (dumps(sig), existing["id"]))
            return self.get(existing["id"])
        rid, now = new_id("ref"), iso(self.ctx.clock.now())
        full = {**prov, "retrieval": "manual", "asserted_by": "user", "sha256_verified": True,
                "registered_identity": art["registered_identity"]}
        self.ctx.db.execute("INSERT INTO deep_references(id, schema_version, artifact_id, sha256, provenance, provenance_digest,"
                            " signature, registered_at) VALUES (?,?,?,?,?,?,?,?)",
                            (rid, SCHEMA_VERSION, art["id"], art["sha256"], dumps(full), pdig, dumps(sig), now))
        self.ctx.audit.record("artifact", "deep.reference.register", target=rid, request_id=request_id,
                              details={"artifact_id": art["id"], "sha256": art["sha256"], "vendor": prov["vendor"],
                                       "product": prov["product"], "version": prov["version"]})
        return self.get(rid)

    def _out(self, r):
        art = self.ctx.artifacts.get(r["artifact_id"])
        lims = list(LIMITATIONS)
        if art["status"] != "valid" or art["sha256"] != r["sha256"]:
            lims.insert(0, f"The reference file is now {art['status']}; it no longer matches the registered SHA-256.")
        return {"schema_version": r["schema_version"], "id": r["id"], "artifact_id": r["artifact_id"], "sha256": r["sha256"],
                "artifact_status": art["status"], "display_name": art["display_name"],
                "provenance": loads(r["provenance"], {}), "signature": loads(r["signature"], {}),
                "registered_at": r["registered_at"], "limitations": lims}

    def get(self, rid):
        r = self.ctx.db.query_one("SELECT * FROM deep_references WHERE id = ?", (rid,))
        if not r:
            raise NotFound("reference")
        return self._out(r)

    def row(self, rid):
        r = self.ctx.db.query_one("SELECT * FROM deep_references WHERE id = ?", (rid,))
        if not r:
            raise NotFound("reference")
        return r

    def list(self, *, limit, offset):
        total = self.ctx.db.scalar("SELECT COUNT(*) FROM deep_references")
        rows = self.ctx.db.query("SELECT * FROM deep_references ORDER BY registered_at DESC, id LIMIT ? OFFSET ?", (limit, offset))
        return [self._out(r) for r in rows], total
