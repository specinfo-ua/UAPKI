"""Values of the types to JSON and back"""

from __future__ import annotations

import base64
import ctypes
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

from .types import ENUMS, FIELDS, TYPES

#: For the tests: an answer that does not match the description of the API is an error
strict = False

_EMPTY = {"string": "", "hex": "", "int": 0, "bool": False, "bytes": b""}


@lru_cache(maxsize=None)
def parse(kind: str) -> tuple[str, str, bool]:
    """The type from the description of the API: (name, "" | "[]" | "{}", may be absent)"""
    optional = kind.endswith("?")
    kind = kind.rstrip("?")
    if kind == "hex|string{}":  # an OCSP responder: the key identifier or the name
        return "any", "", optional
    if kind.endswith(("[]", "{}")):
        return kind[:-2], kind[-2:], optional
    return kind, "", optional


def encode(value: Any, kind: str) -> Any:
    name, suffix, _ = parse(kind)
    if suffix == "[]":
        return [_encode(item, name) for item in value]
    if suffix == "{}":
        return {key: _encode(item, name) for key, item in value.items()}
    return _encode(value, name)


def _encode(value: Any, name: str) -> Any:
    if name == "bytes":
        return base64.b64encode(value).decode("ascii")
    if name == "address":
        return value.to_bytes(ctypes.sizeof(ctypes.c_void_p), "big").hex()
    if name == "time":
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc)
        return value.strftime("%Y-%m-%d %H:%M:%S")
    if name in TYPES:
        if not isinstance(value, TYPES[name]):
            raise TypeError(f"{name} is expected, not {type(value).__name__}")
        return encode_fields((json_name, getattr(value, field), kind) for field, json_name, kind in FIELDS[TYPES[name]])
    return value


def encode_fields(fields: Any) -> dict[str, Any]:
    """The fields that have a value"""
    return {name: encode(value, kind) for name, value, kind in fields if value is not None}


def decode(value: Any, kind: str) -> Any:
    name, suffix, optional = parse(kind)
    if value is None:
        if optional:
            return None
        return [] if suffix == "[]" else {} if suffix == "{}" else _empty(name)
    if suffix == "[]":
        if isinstance(value, str):  # the addresses of time-stamping services
            return value.split(";") if value else []
        return [_decode(item, name) for item in value]
    if suffix == "{}":
        return {key: _decode(item, name) for key, item in value.items()}
    return _decode(value, name)


def _empty(name: str) -> Any:
    if name in TYPES:
        return _decode({}, name)
    return datetime.min.replace(tzinfo=timezone.utc) if name == "time" else _EMPTY.get(name, "")


def _decode(value: Any, name: str) -> Any:
    if name == "bytes":
        return base64.b64decode(value, validate=True)
    if name == "time":
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S" if len(value) > 16 else "%Y-%m-%d %H:%M").replace(tzinfo=timezone.utc)
    if name in ENUMS:
        try:
            return ENUMS[name](value)
        except ValueError:
            return value  # a value this version does not know
    if name in TYPES:
        fields = FIELDS[TYPES[name]]
        if strict and name != "ErrorDetails":  # after an error the result may have fields of the method
            extra = value.keys() - {json_name for _, json_name, _ in fields}
            # A flag that is not set and an empty list may be left out
            absent = [json_name for _, json_name, kind in fields if not kind.endswith(("?", "[]", "bool")) and value.get(json_name) is None]
            if extra or absent:
                raise ValueError(f"{name}: not described {sorted(extra)}, absent {absent}")
        return TYPES[name](**{field: decode(value.get(json_name), kind) for field, json_name, kind in fields})
    return value
