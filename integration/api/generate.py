#!/usr/bin/env python3
"""The types and the methods of the wrappers from uapki-api.json: python3 generate.py

A change of the JSON API is written to uapki-api.json, then this script is run: the wrappers for Python, Node.js, Go and
PHP get it at once. .NET and Java are written by hand. --check only tells whether the files are up to date.
"""

import json
import os
import re
import sys
import textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
with open(os.path.join(HERE, "uapki-api.json"), encoding="utf-8") as f:
    API = json.load(f)
ENUMS, TYPES, METHODS = API["enums"], API["types"], API["methods"]
NOTE = "Generated from integration/api/uapki-api.json by generate.py: do not edit"
FILES = {}


def parse(text):
    """The type of a field: (name, "" | "[]" | "{}", may be absent)"""
    optional = text.endswith("?")
    text = text.rstrip("?")
    if text == "hex|string{}":
        return "responder", "", optional
    for suffix in ("[]", "{}"):
        if text.endswith(suffix):
            return text[:-2], suffix, optional
    return text, "", optional


def enum_value(value):
    """An enum value is the value or [the value, its name in Ukrainian, in English]"""
    return value[0] if isinstance(value, list) else value


def result_of(method):
    """(field of the result that is returned or None, its type) or None"""
    result = method.get("result")
    if result is None:
        return None
    field, _, kind = result.rpartition(": ")
    return field or None, kind


def library_method(key):
    """The method of the library: "BUILD_CMS_2PASS.step1" is of BUILD_CMS_2PASS, "LIST_TRUST_LISTS/updates" is of LIST_TRUST_LISTS"""
    return re.split("[./]", key)[0]


def request_types():
    """The types the application fills in: they go to the library"""
    found = set()

    def add(fields):
        for kind, _ in fields.values():
            name = parse(kind)[0]
            if name in TYPES and name not in found:
                found.add(name)
                add(TYPES[name]["fields"])
    for method in METHODS.values():
        if method["parameters"] != "any":
            add(method["parameters"])
    return found


def answer_types():
    """The types of the answers and of the details of an error"""
    found = set()

    def add(name):
        if name in TYPES and name not in found:
            found.add(name)
            for kind, _ in TYPES[name]["fields"].values():
                add(parse(kind)[0])
    for method in METHODS.values():
        if method.get("result"):
            add(parse(result_of(method)[1])[0])
    add("ErrorDetails")
    return found


REQUESTS = request_types()
ANSWERS = answer_types()


# ---------------------------------------------------------------------------------------------------------- Python

PY_NAMES = {"cA": "ca", "from": "from_", "contentTS": "content_ts", "signatureTS": "signature_ts", "archiveTS": "archive_ts", "includeContentTS": "include_content_ts"}
PY_TYPES = {"string": "str", "hex": "str", "int": "int", "address": "int", "bool": "bool", "bytes": "Bytes", "time": "datetime", "any": "Any", "responder": "str | dict[str, str]"}
PY_DEFAULTS = {"str": '""', "int": "0", "bool": "False", "Bytes": 'b""'}


def snake(name):
    return PY_NAMES.get(name) or re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name).lower()


def py_type(kind):
    name, suffix, optional = parse(kind)
    name = PY_TYPES.get(name) or (name + " | str" if name in ENUMS else name)
    name = {"[]": "list[%s]", "{}": "dict[str, %s]"}.get(suffix, "%s") % name
    return name + " | None" if optional else name


def py_doc(text, indent):
    text = text.replace("\\", "\\\\").replace('"""', "'''")
    if text.endswith('"'):
        text += "."
    pad = " " * indent
    return textwrap.fill('"""' + text + '"""', 120, initial_indent=pad, subsequent_indent=pad, break_long_words=False, break_on_hyphens=False)


def py_field_doc(text):
    return textwrap.fill(text, 120, initial_indent="    #: ", subsequent_indent="    #: ", break_long_words=False, break_on_hyphens=False)


def python():
    out = ['"""The types of the JSON API of the library"""', "", "# " + NOTE, "from __future__ import annotations", "", "import enum",
           "from dataclasses import dataclass", "from datetime import datetime", "from typing import Any, TypeAlias", "", "#: bytes: the name is taken by fields",
           "Bytes: TypeAlias = bytes", ""]
    names = []
    for name, item in ENUMS.items():
        names.append(name)
        out += ["", "class %s(enum.StrEnum):" % name, py_doc(item["doc"], 4), ""]
        out += ['    %s = "%s"' % (const, enum_value(value)) for const, value in item["values"].items()]
        out.append("")
    for name, item in TYPES.items():
        names.append(name)
        out += ["", "@dataclass(kw_only=True, slots=True)", "class %s:" % name, py_doc(item["doc"], 4), ""]
        for field, (kind, doc) in item["fields"].items():
            value = "" if name in REQUESTS and not kind.endswith("?") else " = None" if kind.endswith("?") else ""
            out += [py_field_doc(doc), "    %s: %s%s" % (snake(field), py_type(kind), value)]
        out.append("")
    out += ["", "#: The fields of the types: the name here, the name in JSON, the type", "FIELDS: dict[type, tuple[tuple[str, str, str], ...]] = {"]
    for name, item in TYPES.items():
        out.append("    %s: (" % name)
        out += ['        ("%s", "%s", "%s"),' % (snake(field), field, kind) for field, (kind, _) in item["fields"].items()]
        out.append("    ),")
    out += ["}", "", "TYPES: dict[str, type] = {t.__name__: t for t in FIELDS}", "ENUMS: dict[str, type[enum.StrEnum]] = {",
            *('    "%s": %s,' % (n, n) for n in ENUMS), "}", "", "__all__ = [", *('    "%s",' % n for n in names), "]", ""]
    FILES["Python/src/uapki/types.py"] = "\n".join(out)

    out = ['"""Names of the algorithms and formats for the user, curves by their encoding"""', "", "# " + NOTE, "from __future__ import annotations", "",
           "#: By the type and the value: (in Ukrainian, in English)", "NAMES: dict[str, dict[str, tuple[str, str]]] = {"]
    for name, item in ENUMS.items():
        values = [v for v in item["values"].values() if isinstance(v, list)]
        if values:
            out.append('    "%s": {' % name)
            out += ["        %s: (%s, %s)," % tuple(json.dumps(x, ensure_ascii=False) for x in v) for v in values]
            out.append("    },")
    out += ["}", "", "#: SHA-256 of the DER of a curve: its KeyParameter", "CURVES: dict[str, str] = {",
            *('    "%s": "%s",' % pair for pair in API["curves"].items()), "}", ""]
    FILES["Python/src/uapki/_names.py"] = "\n".join(out)

    out = ['"""The methods of the JSON API of the library"""', "", "# " + NOTE, "from __future__ import annotations", "", "from datetime import datetime", "from typing import Any", "",
           "from . import types as t", "from .types import Bytes", ""]
    for scope, name, base in (("memory", "MemoryMethods", ""), (None, "SessionMethods", "(MemoryMethods)")):
        out += ["", "class %s%s:" % (name, base),
                py_doc("Methods that also work on the shared memory of sessions" if scope else "All the methods of the library", 4), "",
                "    __slots__ = ()"]
        if scope:
            out += ["", "    def _call(self, method: str, parameters: dict[str, tuple[Any, str]], result: str | None = None) -> Any:", "        raise NotImplementedError"]
        for key, item in METHODS.items():
            if item.get("scope") == scope:
                out += python_method(key, item)
        out.append("")
    FILES["Python/src/uapki/_methods.py"] = "\n".join(out)


def py_qualified(kind):
    return re.sub(r"\b(%s)\b" % "|".join(list(ENUMS) + list(TYPES)), r"t.\1", py_type(kind))


def python_method(key, item):
    result = result_of(item)
    returns = py_qualified(result[1]) if result else "None"
    if result and parse(result[1])[0] in ENUMS:
        returns = returns.replace(" | str", "")
    lines = [""]
    any_parameters = item["parameters"] == "any"
    parameters = {} if any_parameters else item["parameters"]
    signature = ["self"]
    if any_parameters:
        signature.append("parameters: dict[str, Any] | None = None")
    elif parameters:
        required = {k: v for k, v in parameters.items() if not v[0].endswith("?")}
        optional = {k: v for k, v in parameters.items() if v[0].endswith("?")}
        signature += ["%s: %s" % (snake(k), py_qualified(v[0])) for k, v in required.items()]
        if optional:
            signature += ["*"] + ["%s: %s = None" % (snake(k), py_qualified(v[0])) for k, v in optional.items()]
    text = "    def %s(%s) -> %s:" % (snake(item["name"]), ", ".join(signature), returns)
    if len(text) > 120:
        text = "    def %s(\n        %s,\n    ) -> %s:" % (snake(item["name"]), ",\n        ".join(signature), returns)
    lines.append(text)
    lines.append(py_doc("%s (%s)" % (item["doc"], library_method(key)), 8) if not parameters else py_doc("%s (%s)" % (item["doc"], library_method(key)), 8)[:-3])
    if parameters:
        lines.append("")
        for k, v in parameters.items():
            lines.append(textwrap.fill(":param %s: %s" % (snake(k), v[1].replace("\\", "\\\\")), 120, initial_indent=" " * 8, subsequent_indent=" " * 12, break_long_words=False, break_on_hyphens=False))
        lines.append('        """')
    body = '{name: (value, "any") for name, value in (parameters or {}).items()}' if any_parameters else "{%s}" % ", ".join('"%s": (%s, "%s")' % (k, snake(k), v[0]) for k, v in parameters.items())
    call = 'self._call("%s", %s%s)' % (key, body, ', "%s"' % item["result"] if result else "")
    text = "        %s%s" % ("return " if result else "", call)
    if len(text) > 120 and parameters:
        body = "{\n%s\n        }" % "\n".join('            "%s": (%s, "%s"),' % (k, snake(k), v[0]) for k, v in parameters.items())
        text = '        %sself._call("%s", %s%s)' % ("return " if result else "", key, body, ', "%s"' % item["result"] if result else "")
    lines.append(text)
    return lines


# ------------------------------------------------------------------------------------------------------ TypeScript

TS_TYPES = {"string": "string", "hex": "string", "int": "number", "address": "Uint8Array", "bool": "boolean", "bytes": "Uint8Array", "time": "Date", "any": "unknown",
            "responder": "string | Record<string, string>"}


def ts_type(kind, prefix=""):
    name, suffix, _ = parse(kind)
    name = TS_TYPES.get(name) or prefix + name + (" | (string & {})" if name in ENUMS else "")
    if suffix == "[]":
        return "(%s)[]" % name if "|" in name else name + "[]"
    return "Record<string, %s>" % name if suffix else name


def ts_doc(text, indent):
    pad = " " * indent
    text = text.replace("*/", "* /")
    if len(text) + indent + 7 <= 120:
        return "%s/** %s */" % (pad, text)
    return "%s/**\n%s\n%s */" % (pad, textwrap.fill(text, 120, initial_indent=pad + " * ", subsequent_indent=pad + " * ", break_long_words=False, break_on_hyphens=False), pad)


def ts_fields(fields, indent, prefix=""):
    out = []
    for field, (kind, doc) in fields.items():
        out += [ts_doc(doc, indent), "%s%s%s: %s;" % (" " * indent, field, "?" if kind.endswith("?") else "", ts_type(kind, prefix))]
    return out


def typescript():
    out = ["// The types of the JSON API of the library", "// " + NOTE, ""]
    for name, item in ENUMS.items():
        out += [ts_doc(item["doc"], 0), "export const %s = {" % name]
        out += ['  %s: "%s",' % (const, enum_value(value)) for const, value in item["values"].items()]
        out += ["} as const;", "export type %s = (typeof %s)[keyof typeof %s];" % (name, name, name), ""]
    for name, item in TYPES.items():
        out += [ts_doc(item["doc"], 0), "export interface %s {" % name, *ts_fields(item["fields"], 2), "}", ""]
    FILES["Node.js/src/types.ts"] = "\n".join(out)

    out = ["// What the values of the answers are, names of the algorithms and formats, curves by their encoding", "// " + NOTE, "",
           "export const FIELDS: Record<string, Record<string, string>> = {"]
    for name, item in TYPES.items():
        if name not in REQUESTS or name in ANSWERS:
            out += ["  %s: {" % name, *('    %s: "%s",' % (field, kind) for field, (kind, _) in item["fields"].items()), "  },"]
    out += ["};", "", "/** By the type and the value: in Ukrainian, in English */", "export const NAMES: Record<string, Record<string, readonly [string, string]>> = {"]
    for name, item in ENUMS.items():
        values = [v for v in item["values"].values() if isinstance(v, list)]
        if values:
            out += ["  %s: {" % name, *("    %s: [%s, %s]," % tuple(json.dumps(x, ensure_ascii=False) for x in v) for v in values), "  },"]
    out += ["};", "", "/** SHA-256 of the DER of a curve: its KeyParameter */", "export const CURVES: Record<string, string> = {",
            *('  "%s": "%s",' % (key, enum_value(ENUMS["KeyParameter"]["values"][name])) for key, name in API["curves"].items()), "};", ""]
    FILES["Node.js/src/tables.ts"] = "\n".join(out)

    out = ["// The methods of the JSON API of the library", "// " + NOTE, "", 'import type * as t from "./types.ts";', ""]
    for scope, name, base, doc in (("memory", "MemoryMethods", "", "Methods that also work on the shared memory of sessions"), (None, "SessionMethods", " extends MemoryMethods", "All the methods of the library")):
        out += [ts_doc(doc, 0), "export abstract class %s%s {" % (name, base)]
        if scope:
            out += ["  /** @internal */", "  protected abstract request(method: string, parameters: object, result?: string): Promise<unknown>;"]
        for key, item in METHODS.items():
            if item.get("scope") == scope:
                out += typescript_method(key, item)
        out += ["}", ""]
    FILES["Node.js/src/methods.ts"] = "\n".join(out)


def typescript_method(key, item):
    result = result_of(item)
    returns = ts_type(result[1], "t.") if result else "void"
    if result and result[1].endswith("?"):
        returns += " | undefined"
    out = ["", ts_doc("%s (%s)" % (item["doc"], library_method(key)), 2)]
    if item["parameters"] == "any":
        out.append("  %s(parameters: Record<string, unknown> = {}): Promise<%s> {" % (item["name"], returns))
    elif item["parameters"]:
        required = any(not kind.endswith("?") for kind, _ in item["parameters"].values())
        out += ["  %s(parameters: {" % item["name"], *ts_fields(item["parameters"], 4, "t."), "  }%s): Promise<%s> {" % ("" if required else " = {}", returns)]
    else:
        out.append("  %s(): Promise<%s> {" % (item["name"], returns))
    call = 'this.request("%s", %s%s) as Promise<%s>' % (key, "parameters" if item["parameters"] else "{}", ', "%s"' % item["result"] if result else "", returns)
    return out + ["    return %s;" % call, "  }"]


# -------------------------------------------------------------------------------------------------------------- Go

GO_WORDS = {word: word.upper() for word in ("api asn1 ca cm cmp cms cn cps crl csr dns eku id id2 kdf mac ocsp pfx piv pka pkcs11 poe qc rw spki "
                                            "tbs ts tsa tsp uri url utc xml").split()}
GO_WORDS.update({"ids": "IDs", "crls": "CRLs", "urls": "URLs", "cades": "CAdES", "xades": "XAdES"})
GO_TYPES = {"string": "string", "hex": "string", "int": "int", "address": "Address", "bool": "bool", "bytes": "[]byte", "time": "Time", "any": "any",
            "responder": "Responder"}
#: The names of the algorithms stay as they are, in the other enumerations TOTAL_VALID is TotalValid
GO_ALGORITHMS = ("KeyAlgo", "KeyParameter", "SignAlgo", "HashAlgo", "CipherAlgo")
GO_CONSTANT_WORDS = {"CADES": "CAdES", "XADES": "XAdES", "XMLDSIG": "XMLDSig", **{word: word for word in "A B BES C CMS CRL ETSI LT LTA OCSP RAW RO RW T XL".split()}}
#: false is not the same as no value
GO_BOOL_POINTERS = {("CrlCacheParams", "useDeltaCrl"), ("SignParams", "detachedData"), ("ValidationPolicy", "caRemovesExpiredCerts"),
                    ("ValidationPolicy", "checkCriticalExtensions"), ("SignatureQuality", "confirmedByTrustedList"), ("KeyState", "buttonPressed"),
                    ("ValidateByOcspInfo", "nonceMatches"),
                    ("SELF_TEST", "run"), ("VERIFY", "returnContent"), ("CRL_INFO", "showRevokedCerts")}


def go_words(name):
    return ["CA"] if name == "cA" else re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", name)


def go_name(name):
    return "".join(GO_WORDS.get(word.lower()) or word[0].upper() + word[1:] for word in go_words(name))


def go_argument(name):
    words = go_words(name)
    return words[0].lower() + go_name("".join(word[0].upper() + word[1:] for word in words[1:])) if len(words) > 1 else words[0].lower()


def go_type(kind, owner="", field=""):
    name, suffix, optional = parse(kind)
    if (owner, field) == ("TspParams", "url"):
        return "StringList"  # INIT returns it as one string
    if owner == "TrustListCacheInfo" and name == "int":
        return "int"  # without the directory of the lists there are no lists of it
    if name == "int" and (field in ("size", "integer") or field.endswith("Memory")):
        return "*int64" if optional and field != "size" else "int64"
    go = GO_TYPES.get(name) or go_name(name)
    if suffix:
        return {"[]": "[]", "{}": "map[string]"}[suffix] + go
    pointer = optional and (name in TYPES or name in ("int", "responder") or (owner, field) in GO_BOOL_POINTERS)
    return "*" + go if pointer else go


def go_doc(text, indent=0):
    pad = "\t" * indent + "// "
    return textwrap.fill(text, 120 - 3 * indent, initial_indent=pad, subsequent_indent=pad, break_long_words=False, break_on_hyphens=False)


def go_fields(fields, owner, indent=1):
    out = []
    for field, (kind, doc) in fields.items():
        out += [go_doc(doc, indent), '%s%s %s `json:"%s%s"`' % ("\t" * indent, go_name(field), go_type(kind, owner, field), field, ",omitzero" if kind.endswith("?") else "")]
    return out


def go_constant(enum, name):
    if enum in GO_ALGORITHMS:
        return go_name(enum) + name
    return go_name(enum) + ("_" if enum == "SignatureFormat" else "").join(GO_CONSTANT_WORDS.get(word) or word.capitalize() for word in name.split("_"))


def go():
    head = ["// " + NOTE.replace(": do not edit", ". DO NOT EDIT."), "", "package uapki", ""]
    out = list(head)
    for name, item in ENUMS.items():
        constants = [(go_constant(name, const), enum_value(value)) for const, value in item["values"].items()]
        width = max(len(const) for const, _ in constants)
        out += [go_doc("%s: %s" % (go_name(name), item["doc"])), "type %s string" % go_name(name), "", "const ("]
        out += ['\t%s %s = "%s"' % (const.ljust(width), go_name(name), value) for const, value in constants] + [")", ""]
    for name, item in TYPES.items():
        out += [go_doc("%s: %s" % (go_name(name), item["doc"])), "type %s struct {" % go_name(name), *go_fields(item["fields"], name), "}", ""]
    for key, item in METHODS.items():
        if item["parameters"] != "any" and len(item["parameters"]) > 1:
            name = go_request(item)
            assert name not in {go_name(t) for t in TYPES}, name
            out += [go_doc("%s: the parameters of %s" % (name, go_name(item["name"]))), "type %s struct {" % name, *go_fields(item["parameters"], key), "}", ""]
    FILES["Go/types.go"] = "\n".join(out[:-1]) + "\n"

    out = list(head) + ["// displayNames has the names of the algorithms and formats: in Ukrainian and in English", "var displayNames = []struct {", "\tvalue  any", "\tuk, en string", "}{"]
    for name, item in ENUMS.items():
        out += ['\t{%s, %s, %s},' % (go_constant(name, const), *(json.dumps(x, ensure_ascii=False) for x in value[1:]))
                for const, value in item["values"].items() if isinstance(value, list)]
    out += ["}", "", "// curves has the curves by SHA-256 of their DER", "var curves = []struct {", "\thash  string", "\tcurve KeyParameter", "}{"]
    out += ['\t{"%s", %s},' % (key, go_constant("KeyParameter", name)) for key, name in API["curves"].items()] + ["}", ""]
    FILES["Go/names.go"] = "\n".join(out)

    out = list(head)
    for scope, name, base, doc in (("memory", "MemoryMethods", "caller caller", "the methods that also work on the shared memory of sessions"),
                                   (None, "SessionMethods", "MemoryMethods", "all the methods of the library")):
        out += ["// %s: %s" % (name, doc), "type %s struct {" % name, "\t" + base, "}", ""]
        for key, item in METHODS.items():
            if item.get("scope") == scope:
                out += go_method(name, key, item)
    FILES["Go/methods.go"] = "\n".join(out[:-1]) + "\n"

    out = list(head) + ["// The description of the answers for the tests", "", "var apiFields = []struct{ owner, field, kind string }{"]
    out += ['\t{"%s", "%s", "%s"},' % (name, field, kind) for name in TYPES if name in ANSWERS for field, (kind, _) in TYPES[name]["fields"].items()]
    out += ["}", "", "var apiResults = []struct{ method, kind string }{"]
    out += ['\t{"%s", "%s"},' % (key, result_of(item)[1]) for key, item in METHODS.items() if item.get("result")] + ["}", ""]
    FILES["Go/api_test.go"] = "\n".join(out)


def go_request(item):
    return go_name(item["name"]) + "Request"


def go_method(owner, key, item):
    parameters, result = item["parameters"], result_of(item)
    if parameters == "any":
        arguments, value = "parameters map[string]any", "parameters"
    elif not parameters:
        arguments, value = "", "nil"
    elif len(parameters) == 1:
        (field, (kind, _)), = parameters.items()
        arguments = "%s %s" % (go_argument(field), go_type(kind, key, field))
        value = 'map[string]any{"%s": %s}' % (field, go_argument(field))
        if kind.endswith("?"):
            value = 'optional("%s", %s)' % (field, go_argument(field))
    else:
        arguments, value = "request " + go_request(item), "request"
    doc = "%s (%s): %s" % (go_name(item["name"]), library_method(key), item["doc"][0].lower() + item["doc"][1:] if item["doc"][1:2].islower() else item["doc"])
    if parameters != "any" and len(parameters) == 1:
        doc += ". %s: %s" % (go_argument(field), parameters[field][1])
    if result is None:
        returns, call = "error", 'callNone(m.caller, "%s", %s)' % (key, value)
    else:
        name, suffix, _ = parse(result[1])
        kind = go_type(result[1])
        is_object = name in TYPES and not suffix
        returns = "(%s%s, error)" % ("*" if is_object else "", kind)
        call = '%s[%s](m.caller, "%s", "%s", %s)' % ("callObject" if is_object else "call", kind, key, result[0] or "", value)
    return [go_doc(doc), "func (m %s) %s(%s) %s {" % (owner, go_name(item["name"]), arguments, returns), "\treturn " + call, "}", ""]


# ------------------------------------------------------------------------------------------------------------- PHP

PHP_TYPES = {"string": "string", "hex": "string", "int": "int", "address": "\\FFI\\CData", "bool": "bool", "bytes": "string",
             "time": "\\DateTimeImmutable", "any": "mixed", "responder": "string|array"}
PHP_HEAD = ["<?php", "", "// " + NOTE, "", "declare(strict_types=1);", "", "namespace Uapki;", ""]


def php_type(kind):
    name, suffix, optional = parse(kind)
    php = "array" if suffix else PHP_TYPES.get(name) or (name + "|string" if name in ENUMS else name)
    if not optional or php == "mixed":
        return php
    return php + "|null" if "|" in php else "?" + php


def php_doc_type(kind):
    name, suffix, optional = parse(kind)
    php = "string|array<string, string>" if name == "responder" else PHP_TYPES.get(name) or (name + "|string" if name in ENUMS else name)
    php = {"[]": "list<%s>", "{}": "array<string, %s>"}.get(suffix, "%s") % php
    return php + "|null" if optional and php != "mixed" else php


def php_doc(lines, indent):
    pad = " " * indent
    text = [line for item in lines for line in (textwrap.wrap(item.replace("*/", "* /"), 116 - indent, break_long_words=False, break_on_hyphens=False,
                                                              subsequent_indent="    " if item.startswith("@") else "") or [""])]
    if len(text) == 1:
        return ["%s/** %s */" % (pad, text[0])]
    return [pad + "/**", *(("%s * %s" % (pad, line)).rstrip() for line in text), pad + " */"]


def php_parameters(fields, prefix):
    """The mandatory ones are the first"""
    ordered = sorted(fields.items(), key=lambda item: item[1][0].endswith("?"))
    return (["        %s%s $%s%s," % (prefix, php_type(kind), field, " = null" if kind.endswith("?") else "") for field, (kind, _) in ordered],
            ["@param %s $%s %s" % (php_doc_type(kind), field, doc) for field, (kind, doc) in ordered])


def php():
    for name, item in ENUMS.items():
        out = [*PHP_HEAD, *php_doc([item["doc"]], 0), "enum %s: string" % name, "{"]
        out += ["    case %s = '%s';" % (const, enum_value(value)) for const, value in item["values"].items()] + ["}", ""]
        FILES["PHP/src/%s.php" % name] = "\n".join(out)
    for name, item in TYPES.items():
        parameters, docs = php_parameters(item["fields"], "public ")
        out = [*PHP_HEAD, *php_doc([item["doc"]], 0), "final class %s" % name, "{", "    /** @internal The types of the fields in JSON */", "    public const array FIELDS = ["]
        out += ["        '%s' => '%s'," % (field, kind) for field, (kind, _) in item["fields"].items()] + ["    ];", ""]
        out += [*php_doc(docs, 4), "    public function __construct(", *parameters, "    ) {", "    }", "}", ""]
        FILES["PHP/src/%s.php" % name] = "\n".join(out)

    out = [*PHP_HEAD, "/** @internal Names of the algorithms and formats, curves by their encoding */", "final class Names", "{",
           "    /** By the type and the value: in Ukrainian, in English */", "    public const array NAMES = ["]
    quote = lambda text: "'%s'" % text.replace("\\", "\\\\").replace("'", "\\'")
    for name, item in ENUMS.items():
        values = [v for v in item["values"].values() if isinstance(v, list)]
        if values:
            out += ["        %s::class => [" % name, *("            %s => [%s, %s]," % tuple(map(quote, v)) for v in values), "        ],"]
    out += ["    ];", "", "    /** SHA-256 of the DER of a curve: its KeyParameter */", "    public const array CURVES = ["]
    out += ["        '%s' => KeyParameter::%s," % pair for pair in API["curves"].items()] + ["    ];", "}", ""]
    FILES["PHP/src/Names.php"] = "\n".join(out)

    for scope, name, head, doc in (("memory", "MemoryMethods", "abstract class MemoryMethods", "The methods that also work on the shared memory of sessions"),
                                   (None, "SessionMethods", "abstract class SessionMethods extends MemoryMethods", "All the methods of the library")):
        out = [*PHP_HEAD, *php_doc([doc], 0), head, "{"]
        if scope:
            out += ["    /**", "     * @param array<string, array{mixed, string}> $parameters The values and their types", "     */",
                    "    abstract protected function call(string $method, array $parameters, ?string $result = null): mixed;", ""]
        for key, item in METHODS.items():
            if item.get("scope") == scope:
                out += php_method(key, item)
        FILES["PHP/src/%s.php" % name] = "\n".join(out[:-1] + ["}", ""])


def php_method(key, item):
    parameters, result = item["parameters"], result_of(item)
    doc = ["%s (%s)" % (item["doc"], library_method(key)), ""]
    if parameters == "any":
        lines, values = ["        array $parameters = [],"], "array_map(static fn (mixed $value): array => [$value, 'any'], $parameters)"
        doc.append("@param array<string, mixed> $parameters")
    else:
        lines, docs = php_parameters(parameters, "")
        doc += docs
        values = "[%s]" % ", ".join("'%s' => [$%s, '%s']" % (field, field, kind) for field, (kind, _) in parameters.items())
        if len(values) > 90:
            values = "[\n%s        ]" % "".join("            '%s' => [$%s, '%s'],\n" % (field, field, kind) for field, (kind, _) in parameters.items())
    returns = "void"
    if result:
        returns = php_type(result[1])
        if parse(result[1])[1]:
            doc.append("@return " + php_doc_type(result[1]))
    doc.append("@throws UapkiException")
    arguments = ", ".join(line.strip().rstrip(",") for line in lines)
    text = "    public function %s(%s): %s" % (item["name"], arguments, returns)
    out = php_doc(doc, 4)
    out += [text, "    {"] if len(text) <= 120 else ["    public function %s(" % item["name"], *lines, "    ): %s {" % returns]
    call = "$this->call('%s', %s%s);" % (key, values, ", '%s'" % item["result"] if result else "")
    return out + ["        %s%s" % ("return " if result else "", call), "    }", ""]


# ------------------------------------------------------------------------------------------------------------- main

def main():
    python()
    typescript()
    go()
    php()
    check = "--check" in sys.argv[1:]
    stale = []
    for name, text in FILES.items():
        path = os.path.join(ROOT, name)
        old = None
        if os.path.exists(path):
            with open(path, encoding="utf-8", newline="") as f:
                old = f.read()
        if old == text:
            continue
        stale.append(name)
        if not check:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(text)
    print("\n".join(("not up to date: " if check else "written: ") + name for name in stale) or "up to date")
    return 1 if check and stale else 0


if __name__ == "__main__":
    sys.exit(main())
