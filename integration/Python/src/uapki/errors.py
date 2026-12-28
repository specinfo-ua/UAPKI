"""The error of the library"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .types import ErrorDetails


class UapkiError(Exception):
    """An error of the library. A text for the user is the work of the application: it has the code, the name and the details"""

    #: Code of the error
    code: int
    #: Name of the error, for example "CERT_NOT_FOUND"; None - it is not known
    name: str | None
    #: What the library says about the error besides the code
    details: ErrorDetails | None

    def __init__(self, code: int, name: str | None = None, details: ErrorDetails | None = None) -> None:
        super().__init__(code, name, details)
        self.code = code
        self.name = name
        self.details = details

    def __str__(self) -> str:
        return f"{self.name or 'UAPKI_ERROR'} (0x{self.code:04X})"
