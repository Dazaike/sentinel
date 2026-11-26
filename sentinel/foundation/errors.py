"""Typed API errors. Every failure crossing the /api/v1 boundary is an ApiError with a machine-readable code."""

# code -> default HTTP status
STATUS = {
    "bad_request": 400,
    "validation_failed": 422,
    "invalid_json": 400,
    "unauthorized": 401,
    "token_in_url": 401,
    "forbidden_origin": 403,
    "bad_host": 403,
    "approval_required": 403,
    "approval_invalid": 403,
    "outbound_blocked": 403,
    "not_found": 404,
    "method_not_allowed": 405,
    "conflict": 409,
    "artifact_changed": 409,
    "length_required": 411,
    "payload_too_large": 413,
    "unsupported_media_type": 415,
    "rate_limited": 429,
    "queue_full": 429,
    "budget_exceeded": 402,
    "internal": 500,
    "upstream_error": 502,
    "feature_unavailable": 503,
    "db_busy": 503,
    "v1_unavailable": 503,
    "upstream_timeout": 504,
}


class ApiError(Exception):
    """A safe, typed failure. ``message`` must never contain secrets, tokens or raw sample content."""

    def __init__(self, code, message, *, status=None, details=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status or STATUS.get(code, 400)
        self.details = details or {}

    def envelope(self, request_id):
        body = {"code": self.code, "message": self.message, "request_id": request_id}
        if self.details:
            body["details"] = self.details
        return {"error": body}

    def to_dict(self):
        """Shape stored in job.error."""
        d = {"code": self.code, "message": self.message}
        if self.details:
            d["details"] = self.details
        return d


class ValidationFailed(ApiError):
    def __init__(self, message="request failed validation", errors=None):
        super().__init__("validation_failed", message, details={"errors": errors or []})


class NotFound(ApiError):
    def __init__(self, what="resource"):
        super().__init__("not_found", f"{what} not found")


class Conflict(ApiError):
    def __init__(self, message, details=None):
        super().__init__("conflict", message, details=details)


class FeatureUnavailable(ApiError):
    def __init__(self, feature, reason):
        super().__init__("feature_unavailable", f"{feature} is unavailable: {reason}", details={"feature": feature, "reason": reason})


class ApprovalInvalid(ApiError):
    def __init__(self, reason):
        super().__init__("approval_invalid", "approval is invalid, expired, already used, or does not match this request",
                         details={"reason": reason})


class ArtifactChanged(ApiError):
    def __init__(self, artifact_id, reason):
        super().__init__("artifact_changed", "artifact no longer matches its registered identity",
                         details={"artifact_id": artifact_id, "reason": reason})


class OutboundBlocked(ApiError):
    def __init__(self, reason, message=None):
        super().__init__("outbound_blocked", message or f"outbound request blocked: {reason}", details={"reason": reason})


class QueueFull(ApiError):
    def __init__(self, pool):
        super().__init__("queue_full", f"the {pool} job queue is full; try again later", details={"pool": pool})
