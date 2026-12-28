"""Names of the algorithms, key parameters and signature formats for the user"""

from __future__ import annotations

from enum import StrEnum

from ._names import NAMES


def display_name(value: StrEnum | str, language: str = "uk") -> str:
    """The name of a KeyAlgo, KeyParameter, SignAlgo, HashAlgo or SignatureFormat: "uk" or "en". Another value is returned as it is"""
    names = NAMES.get(type(value).__name__, {}).get(str(value))
    return names[language == "en"] if names else str(value)
