"""Minimal JSON-Schema subset validator (stdlib). Used for request bodies and for untrusted model/tool output.

Supported keywords: type (str or list; "integer" excludes bool), enum, const, required, properties,
additionalProperties (bool or schema; default True as in JSON Schema), minLength/maxLength, pattern (re.search),
minimum/maximum, items, minItems/maxItems, anyOf. Unknown keywords are ignored except where listed in
``UNSUPPORTED`` (rejected at schema-check time so a schema never silently means less than its author intended).
"""
import re

from .errors import ValidationFailed

UNSUPPORTED = {"$ref", "allOf", "oneOf", "not", "if", "then", "else", "patternProperties", "dependentRequired",
               "uniqueItems", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "format", "minProperties", "maxProperties"}
MAX_ERRORS = 50
MAX_DEPTH = 64

_TYPES = {
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "null": lambda v: v is None,
}
_PATTERNS = {}


def _pattern(p):
    c = _PATTERNS.get(p)
    if c is None:
        c = _PATTERNS[p] = re.compile(p)
    return c


def check_schema(schema, path="$"):
    """Raise ValueError if the schema uses an unsupported keyword or an unknown type (programming error)."""
    if not isinstance(schema, dict):
        raise ValueError(f"schema at {path} must be an object")
    bad = UNSUPPORTED & set(schema)
    if bad:
        raise ValueError(f"unsupported schema keyword(s) at {path}: {sorted(bad)}")
    t = schema.get("type")
    for tt in ([t] if isinstance(t, str) else t or []):
        if tt not in _TYPES:
            raise ValueError(f"unknown type {tt!r} at {path}")
    if "pattern" in schema:
        _pattern(schema["pattern"])
    for k, sub in (schema.get("properties") or {}).items():
        check_schema(sub, f"{path}.{k}")
    if isinstance(schema.get("additionalProperties"), dict):
        check_schema(schema["additionalProperties"], f"{path}.*")
    if "items" in schema:
        check_schema(schema["items"], f"{path}[]")
    for i, sub in enumerate(schema.get("anyOf") or []):
        check_schema(sub, f"{path}.anyOf[{i}]")


def validate(value, schema):
    """Return a list of ``{"path", "code", "message"}`` errors (empty when valid). Never raises on bad input."""
    errors = []
    _validate(value, schema, "$", errors, 0)
    return errors[:MAX_ERRORS]


def ensure(value, schema, message="request failed validation"):
    """Validate or raise ValidationFailed (HTTP 422, code ``validation_failed``, details.errors)."""
    errors = validate(value, schema)
    if errors:
        raise ValidationFailed(message, errors)
    return value


def _err(errors, path, code, message):
    if len(errors) < MAX_ERRORS:
        errors.append({"path": path, "code": code, "message": message})


def _validate(v, s, path, errors, depth):
    if depth > MAX_DEPTH:
        return _err(errors, path, "too_deep", "value is nested too deeply")
    if len(errors) >= MAX_ERRORS:
        return
    if "anyOf" in s:
        if not any(not validate_sub(v, sub, path, depth) for sub in s["anyOf"]):
            _err(errors, path, "any_of", "value matches none of the allowed shapes")
            return
    t = s.get("type")
    if t is not None:
        types = [t] if isinstance(t, str) else t
        if not any(_TYPES[tt](v) for tt in types):
            return _err(errors, path, "type", f"expected {' or '.join(types)}")
    if "const" in s and not _same(v, s["const"]):
        _err(errors, path, "const", "value is not the required constant")
    if "enum" in s and not any(_same(v, e) for e in s["enum"]):
        _err(errors, path, "enum", "value is not one of the allowed values")
    if isinstance(v, str):
        if "minLength" in s and len(v) < s["minLength"]:
            _err(errors, path, "min_length", f"must be at least {s['minLength']} characters")
        if "maxLength" in s and len(v) > s["maxLength"]:
            _err(errors, path, "max_length", f"must be at most {s['maxLength']} characters")
        if "pattern" in s and not _pattern(s["pattern"]).search(v):
            _err(errors, path, "pattern", "does not match the required format")
    if _TYPES["number"](v):
        if "minimum" in s and v < s["minimum"]:
            _err(errors, path, "minimum", f"must be >= {s['minimum']}")
        if "maximum" in s and v > s["maximum"]:
            _err(errors, path, "maximum", f"must be <= {s['maximum']}")
    if isinstance(v, list):
        if "minItems" in s and len(v) < s["minItems"]:
            _err(errors, path, "min_items", f"must have at least {s['minItems']} items")
        if "maxItems" in s and len(v) > s["maxItems"]:
            _err(errors, path, "max_items", f"must have at most {s['maxItems']} items")
            return
        if "items" in s:
            for i, item in enumerate(v):
                _validate(item, s["items"], f"{path}[{i}]", errors, depth + 1)
    if isinstance(v, dict):
        props = s.get("properties") or {}
        for k in s.get("required") or []:
            if k not in v:
                _err(errors, f"{path}.{k}", "required", "is required")
        extra = s.get("additionalProperties", True)
        for k, item in v.items():
            if k in props:
                _validate(item, props[k], f"{path}.{k}", errors, depth + 1)
            elif extra is False:
                _err(errors, f"{path}.{k}", "additional_property", "is not allowed")
            elif isinstance(extra, dict):
                _validate(item, extra, f"{path}.{k}", errors, depth + 1)


def validate_sub(v, s, path, depth):
    errs = []
    _validate(v, s, path, errs, depth + 1)
    return errs


def _same(a, b):
    # JSON equality: True != 1, 1 == 1.0
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    return a == b
