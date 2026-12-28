"""Sessions, their shared memory and the global context of the library"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from types import TracebackType
from typing import Any, Self

from . import _codec
from ._methods import MemoryMethods, SessionMethods
from ._native import library, take_text
from .errors import UapkiError


class _Handle:
    """A native object: it is released after the calls that use it are done"""

    def __init__(self, address: int | None, free: Callable[[int], None], error: tuple[int, str]) -> None:
        if not address:
            raise UapkiError(0x0001, "MEMORY_ALLOC_ERROR")
        self._address = address
        self._free = free
        self._error = error
        self._calls = 0
        self._closed = False
        self._changed = threading.Condition()

    def __enter__(self) -> int:
        with self._changed:
            if self._closed:
                raise UapkiError(*self._error)
            self._calls += 1
        return self._address

    def __exit__(self, *_: object) -> None:
        with self._changed:
            self._calls -= 1
            self._changed.notify_all()

    def close(self) -> None:
        with self._changed:
            if self._closed:
                return
            self._closed = True
            while self._calls:
                self._changed.wait()
        self._free(self._address)


class _Caller:
    """A request to the library and its answer"""

    __slots__ = ()

    def _process(self, request: bytes) -> bytes:
        raise NotImplementedError

    def process(self, request: dict[str, Any]) -> dict[str, Any]:
        """A request as it is in the JSON API: {"method": ..., "parameters": ...}. Returns the whole answer, an error is not raised"""
        text = json.dumps(request, ensure_ascii=False).encode("utf-8")
        return json.loads(self._process(text))

    def _call(self, method: str, parameters: dict[str, tuple[Any, str]], result: str | None = None) -> Any:
        method = method.partition("/")[0]  # "LIST_TRUST_LISTS/updates": one more method of the wrapper for LIST_TRUST_LISTS
        method, _, step = method.partition(".")  # "BUILD_CMS_2PASS.step1": the parameters and the result are in "step1"
        values = _codec.encode_fields((name, *value) for name, value in parameters.items())
        answer = self.process({"method": method, "parameters": {step: values} if step else values})

        error = answer.get("errorCode", 0x2001)
        value = answer.get("result") or {}
        #  With a report on the signatures the error only tells that they are not valid
        has_report = result in ("ValidationResult", "AugmentResult") and value.get("signatureInfos") is not None
        if error != 0 and not has_report:
            raise UapkiError(error, answer.get("error"), _codec.decode(value or None, "ErrorDetails?"))
        if result is None:
            return None
        if result == "AugmentResult":
            value["errorCode"] = error
        field, _, kind = result.rpartition(": ")
        if step:
            value = value.get(step) or {}
        return _codec.decode(value.get(field) if field else value, kind)


class SharedMemory(_Caller, MemoryMethods):
    """Certificates, CRLs and trusted lists that several sessions use together. Close it after the sessions"""

    def __init__(self) -> None:
        lib = library()
        self._memory = _Handle(lib.uapki_session_shared_memory_create(), lib.uapki_session_shared_memory_free, (0x101E, "INVALID_SHARED_MEMORY"))

    def _process(self, request: bytes) -> bytes:
        with self._memory as memory:
            return take_text(library().uapki_session_shared_memory_process(memory, request))

    def close(self) -> None:
        self._memory.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, kind: type[BaseException] | None, error: BaseException | None, trace: TracebackType | None) -> None:
        self.close()


class Session(_Caller, SessionMethods):
    """An independent context of the library: its own settings, caches, opened storage and selected key.

    A session may be used from several threads, but its storage and its selected key are the same for all of them:
    signatures of different users are made in different sessions, which do not wait for each other
    """

    def __init__(self, memory: SharedMemory | None = None) -> None:
        lib = library()
        self._memory = memory._memory if memory else None
        self._session = _Handle(lib.uapki_session_create(), lib.uapki_session_free, (0x101D, "INVALID_SESSION"))

    def _process(self, request: bytes) -> bytes:
        with self._session as session:
            if self._memory is None:
                return take_text(library().uapki_session_process(session, None, request))
            with self._memory as memory:
                return take_text(library().uapki_session_process(session, memory, request))

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, kind: type[BaseException] | None, error: BaseException | None, trace: TracebackType | None) -> None:
        self.close()


class Global(_Caller, SessionMethods):
    """The global context of the library, one for the process, as in the versions 2.x"""

    def _process(self, request: bytes) -> bytes:
        return take_text(library().process(request))
