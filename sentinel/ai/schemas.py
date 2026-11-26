"""Request-body schemas for the AI routes and the ai.cloud_transfer approval params (foundation schema subset)."""

# Patterns end in \Z, not $: the validator uses re.search and $ would accept a trailing newline.
PROVIDER_ID = {"type": "string", "pattern": r"^aip_[0-9a-f]{28}\Z"}
INVESTIGATION_ID = {"type": "string", "pattern": r"^inv_[0-9a-f]{28}\Z"}
APPROVAL_ID = {"type": "string", "pattern": r"^apv_[0-9a-f]{28}\Z"}
MODEL = {"type": "string", "pattern": r"^[A-Za-z0-9._:/@+-]{1,200}\Z"}
MODE = {"enum": ["quick", "deep"]}
MESSAGE = {"type": "string", "minLength": 1, "maxLength": 4000}
BUDGET = {"type": "object", "additionalProperties": False,
          "properties": {"max_cost": {"type": ["number", "null"], "minimum": 0, "maximum": 10000},
                         "max_tokens": {"type": ["integer", "null"], "minimum": 1, "maximum": 10_000_000}}}
TARGET = {"type": "object", "required": ["provider_id"], "additionalProperties": False,
          "properties": {"provider_id": PROVIDER_ID, "model": MODEL}}
TARGETS = {"type": "array", "minItems": 2, "maxItems": 4, "items": TARGET}
PRICE = {"type": ["number", "null"], "minimum": 0, "maximum": 100000}
# API keys go into an HTTP header: printable ASCII only (no spaces, CR/LF or other control characters), bounded length.
# \Z, not $: the validator uses re.search and $ would accept a trailing newline.
API_KEY_PATTERN = r"^[\x21-\x7e]+\Z"
API_KEY_MAX = 1024

PROVIDER = {
    "type": "object", "additionalProperties": False,
    "properties": {
        "id": PROVIDER_ID,
        "name": {"type": "string", "minLength": 1, "maxLength": 80},
        "endpoint": {"type": "string", "minLength": 1, "maxLength": 500},
        "default_model": {"type": ["string", "null"], "pattern": MODEL["pattern"]},
        "timeout_s": {"type": "number", "minimum": 1, "maximum": 600},
        "max_output_tokens": {"type": "integer", "minimum": 256, "maximum": 32768},
        "pricing": {"type": "object", "additionalProperties": False,
                    "properties": {"input_per_mtok": PRICE, "output_per_mtok": PRICE, "currency": {"const": "USD"}}},
        "enabled": {"type": "boolean"},
        "json_mode": {"type": "boolean"},
        "api_key": {"type": "string", "minLength": 1, "maxLength": API_KEY_MAX, "pattern": API_KEY_PATTERN},
        "clear_api_key": {"type": "boolean"},
    },
}
EMPTY = {"type": "object", "additionalProperties": False}
ESTIMATE = {
    "type": "object", "required": ["investigation_id"], "additionalProperties": False,
    "properties": {"investigation_id": INVESTIGATION_ID, "operation": {"enum": ["explain", "chat", "compare"]},
                   "provider_id": PROVIDER_ID, "model": MODEL, "mode": MODE, "message": MESSAGE, "targets": TARGETS,
                   "budget": BUDGET},
}
EXPLAIN = {
    "type": "object", "required": ["investigation_id", "provider_id"], "additionalProperties": False,
    "properties": {"investigation_id": INVESTIGATION_ID, "provider_id": PROVIDER_ID, "model": MODEL, "mode": MODE,
                   "approval_id": APPROVAL_ID, "budget": BUDGET},
}
CHAT = {
    "type": "object", "required": ["message", "provider_id"], "additionalProperties": False,
    "properties": {"message": MESSAGE, "provider_id": PROVIDER_ID, "model": MODEL, "mode": MODE, "approval_id": APPROVAL_ID,
                   "budget": BUDGET},
}
COMPARE = {
    "type": "object", "required": ["investigation_id", "targets"], "additionalProperties": False,
    "properties": {"investigation_id": INVESTIGATION_ID, "targets": TARGETS, "mode": MODE, "approval_id": APPROVAL_ID,
                   "budget": BUDGET},
}
# params of POST /approvals {action: "ai.cloud_transfer", target: {investigation_id}, params: ...}
APPROVAL_PARAMS = {
    "type": "object", "required": ["operation"], "additionalProperties": False,
    "properties": {"operation": {"enum": ["explain", "chat", "compare"]}, "provider_id": PROVIDER_ID, "model": MODEL, "mode": MODE,
                   "message": MESSAGE, "targets": TARGETS, "budget": BUDGET},
}
