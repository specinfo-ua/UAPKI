"""The native library: where it is and its functions"""

from __future__ import annotations

import ctypes
import os
import sys
from functools import cache
from pathlib import Path

from .errors import UapkiError

_FILE = {"win32": "uapki.dll", "darwin": "libuapki.dylib"}.get(sys.platform, "libuapki.so")


def _path() -> str:
    """UAPKI_LIBRARY, then the library of the package, then the search of the system"""
    path = os.environ.get("UAPKI_LIBRARY")
    if path:
        return path
    own = Path(__file__).parent / "native" / _FILE
    return str(own) if own.exists() else _FILE


@cache
def library() -> ctypes.CDLL:
    """The library; it is loaded once, by the first call"""
    lib = ctypes.CDLL(_path())
    pointer, text = ctypes.c_void_p, ctypes.c_char_p
    functions = {
        "process": (pointer, [text]),
        "json_free": (None, [pointer]),
        "uapki_session_create": (pointer, []),
        "uapki_session_free": (None, [pointer]),
        "uapki_session_process": (pointer, [pointer, pointer, text]),
        "uapki_session_shared_memory_create": (pointer, []),
        "uapki_session_shared_memory_free": (None, [pointer]),
        "uapki_session_shared_memory_process": (pointer, [pointer, text]),
    }
    for name, (result, arguments) in functions.items():
        try:
            function = getattr(lib, name)
        except AttributeError:
            raise UapkiError(0x1016, "NOT_SUPPORTED") from None  # a library before version 3.0
        function.restype = result
        function.argtypes = arguments
    return lib


def take_text(address: int | None) -> bytes:
    """The answer of the library; its memory is released"""
    if not address:
        raise UapkiError(0x0001, "MEMORY_ALLOC_ERROR")
    try:
        return ctypes.string_at(address)
    finally:
        library().json_free(address)
