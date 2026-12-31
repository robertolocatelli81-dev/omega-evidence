# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""json.loads with nesting deeper than a bound refused first, by a linear scan.

From cryptovalid (commit f7883c9, verifier.py: json_nesting_depth, JsonTooDeep, JsonTooDeepToRead,
json_loads_bounded; SPEC §30), with the bound as a parameter (512 by default, the value of cryptovalid's
MAX_JSON_DEPTH). A bare json.loads gave up at 995 levels under Python 3.9 and 3.11, 9 999 under 3.13 and 65 168 under
3.14 on the machine of that measure (cryptovalid f7883c9); under 3.14 the depth is the one the stack of the machine
allows (100 000 levels were read on Linux and macOS in CI run 45583189095). With the scan first, one bound on every
Python and every machine.

Under Python 3.9 to 3.11 the parser's levels count against sys.getrecursionlimit(), so a text within the bound was
still a bare RecursionError when the caller was already deep in its own stack (512 levels from 600 frames down: refused
under 3.9 and 3.11, read under 3.13). _RecursionHeadroom, from cryptovalid f7883c9 (verifier.py, where the callers of
json_loads_bounded held it), is now inside json_loads_bounded.

json_loads_strict (0.2.0): the one loader for data that comes from outside, under the rule "Strict JSON" of README.md
(RFC 8259 and RFC 7493 I-JSON, read on the RFC Editor and the datatracker on 2026-12-07): what is outside the rule is
refused with a named reason (JsonRefused.reason, one of REASONS), never accepted in silence."""
import json
import re
import sys
import threading

MAX_JSON_DEPTH = 512

_DEPTH_OUT = re.compile(r'["\[\]{}]')
_DEPTH_IN = re.compile(r'["\\]')


def json_nesting_depth(text: str) -> int:
    """Maximum bracket nesting of a JSON text, by a LINEAR scan (no recursion, no parsing, memory that does not grow
    with the text): brackets inside strings are ignored, escapes honoured."""
    depth = max_depth = 0
    i = 0
    while True:                                  # jumps to the next character that matters (same result as a char loop)
        m = _DEPTH_OUT.search(text, i)
        if m is None:
            break
        ch, i = m.group(), m.end()
        if ch == '"':
            while True:
                m = _DEPTH_IN.search(text, i)
                if m is None:
                    return max_depth             # unterminated string: nothing after it counts
                i = m.end()
                if m.group() == '"':
                    break
                i += 1                           # a backslash escapes the next character, whatever it is
        elif ch in "[{":
            depth += 1
            if depth > max_depth:
                max_depth = depth
        else:
            depth -= 1
    return max_depth


class JsonTooDeep(ValueError):
    pass


class JsonTooDeepToRead(JsonTooDeep, RecursionError):
    """A JSON text nested deeper than the bound, refused before the parser. Both a ValueError and a RecursionError:
    a reader keeps the answer it gave when Python's parser ran out of stack, now at one depth on every Python."""


_HEADROOM_LOCK = threading.Lock()
_HEADROOM = {"users": 0, "saved": None, "set": None}


class _RecursionHeadroom:
    """While a text of `levels` levels is parsed, the interpreter's recursion limit is at least the caller's depth
    + 3 frames a level + 256, so the answer does not depend on how deep the caller's stack already is. The limit is one
    per process: the first parse that raises it saves the caller's value and the last one to finish, in any thread,
    puts it back; if someone else changed the limit meanwhile, their value is kept."""

    def __init__(self, levels: int):
        self.frames = 3 * levels + 256

    def __enter__(self):
        depth = 0
        f = sys._getframe()
        while f is not None:
            depth += 1
            f = f.f_back
        need = depth + self.frames
        with _HEADROOM_LOCK:
            h = _HEADROOM
            if h["users"] == 0:
                h["saved"], h["set"] = sys.getrecursionlimit(), None
            h["users"] += 1
            if sys.getrecursionlimit() < need:
                sys.setrecursionlimit(need)
                h["set"] = need
        return self

    def __exit__(self, *exc):
        with _HEADROOM_LOCK:
            h = _HEADROOM
            h["users"] -= 1
            if h["users"] == 0:
                if h["set"] is not None and sys.getrecursionlimit() == h["set"]:
                    sys.setrecursionlimit(h["saved"])
                h["saved"] = h["set"] = None
        return False


def json_loads_bounded(s, max_depth: int = MAX_JSON_DEPTH, **kw):
    """json.loads, with nesting deeper than `max_depth` refused first (JsonTooDeepToRead). Bytes are decoded first, as
    json.loads decodes them (UTF-8, UTF-16 or UTF-32 by json.detect_encoding, "surrogatepass"): the scan reads
    characters. Scanned as bytes, a UTF-16 text hid its brackets behind a code unit with the byte 0x22 or 0x5C
    (U+2201): 1 100 levels were read under Python 3.13 and a RecursionError under 3.9 (cryptovalid f7883c9).
    The parser is given the stack for the levels of the text, up to MAX_JSON_DEPTH (_RecursionHeadroom): with a
    `max_depth` above 512, a text deeper than 512 is left to the limits of the parser of each Python. A text that is
    not in its encoding is a UnicodeDecodeError with the message of the decoder, holding the bytes refused alone (the
    text may be a key file: the decoder's own error repeats the whole of it in its repr)."""
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise ValueError("max_depth is an int >= 0")
    if isinstance(s, (bytes, bytearray)):
        try:
            s = s.decode(json.detect_encoding(s), "surrogatepass")
        except UnicodeDecodeError as e:
            bad = e
        else:
            bad = None
        if bad is not None:   # its object is the whole text, shown by repr: kept are the bytes refused, at their place
            raise UnicodeDecodeError(bad.encoding, bytes(bad.start) + bad.object[bad.start:bad.end], bad.start, bad.end,
                                     bad.reason)
    depth = json_nesting_depth(s) if isinstance(s, str) else 0
    if depth > max_depth:
        raise JsonTooDeepToRead("JSON nested deeper than %d levels" % max_depth)
    with _RecursionHeadroom(min(depth, MAX_JSON_DEPTH)):
        return json.loads(s, **kw)


MAX_INT_DIGITS = 4300   # Python's default int_max_str_digits (CVE-2020-10735), here the same on every Python

REASONS = ("input_type", "not_utf8", "bom", "not_json", "trailing_data", "duplicate_key", "non_json_constant",
           "number_not_finite", "integer_too_long", "too_deep", "lone_surrogate", "noncharacter")

_SURROGATE = re.compile("[\ud800-\udfff]")
_NONCHARACTER = re.compile("[\ufdd0-\ufdef" + "".join("%s%s" % (chr(p * 0x10000 + 0xFFFE), chr(p * 0x10000 + 0xFFFF))
                                                       for p in range(17)) + "]")


class JsonRefused(ValueError):
    """A text outside the rule "Strict JSON". `reason` is one of REASONS; `detail` holds no value of the text: a
    position, a count, or for duplicate_key the first 64 characters of the member name (a name of the
    structure, as the manifest reports it)."""

    def __init__(self, reason: str, detail: str = ""):
        self.reason, self.detail = reason, detail
        super().__init__(reason + (": " + detail if detail else ""))


def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise JsonRefused("duplicate_key", k[:64])
        out[k] = v
    return out


def _constant(name):
    raise JsonRefused("non_json_constant", name)


# a backslash-u, itself not escaped, that four of 0-9 A-F a-f do not follow; the second finds in one pass the texts that
# may hold one (none, for a text without "\\u" before a character that is not a hexadecimal digit): the first is slower
_ESCAPE_NOT_HEX = re.compile(r"(?<!\\)(?:\\\\)*\\u(?![0-9A-Fa-f]{4})")
_ESCAPE_MAYBE = re.compile(r"\\u(?![0-9A-Fa-f]{4})")


def _ascii_digits(text):
    """json without its C module, up to Python 3.11 (PyPy 3.10 is one), takes a digit of any script for a digit, and so do
    int and float: RFC 8259 section 6 has 0-9 only"""
    if not text.isascii():
        raise JsonRefused("not_json", "a digit that is not 0-9")


def _float(text):
    _ascii_digits(text)
    v = float(text)
    if v - v != 0:                                 # inf or nan: 1e400 would become inf in silence
        raise JsonRefused("number_not_finite", "%d characters" % len(text))
    return v


def _int(text):
    _ascii_digits(text)
    digits = len(text) - text.startswith("-")
    if digits > MAX_INT_DIGITS:                    # checked before int(): no quadratic conversion, the same on every Python
        raise JsonRefused("integer_too_long", "%d digits" % digits)
    try:
        return int(text)
    except ValueError:
        pass                                       # a lower sys.set_int_max_str_digits of the caller
    raise JsonRefused("integer_too_long", "%d digits" % digits)


def _bad_strings(value):
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            if _SURROGATE.search(v):               # a well-formed pair is one character after parsing: this is alone
                raise JsonRefused("lone_surrogate")
            if _NONCHARACTER.search(v):
                raise JsonRefused("noncharacter")
        elif isinstance(v, dict):
            stack.extend(v)
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)


def json_loads_strict(s, max_depth: int = MAX_JSON_DEPTH):
    """The value of the JSON text `s` (bytes in UTF-8, or str) under the rule "Strict JSON" of README.md; JsonRefused
    with the reason otherwise. Refused: another type, bytes not UTF-8, a byte order mark, text that is not JSON, text
    after the value, a member name repeated in an object (at any level), NaN/Infinity/-Infinity, a number that is not
    finite as a double (1e400), an integer of more than MAX_INT_DIGITS digits, nesting deeper than `max_depth`, a lone
    surrogate or a noncharacter (escaped or not) in a name or a string. Each JsonRefused is raised outside the handler
    of the error that caused it: no chained exception carries the text (tests/test_secrets.py)."""
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise ValueError("max_depth is an int >= 0")
    refusal = None
    if isinstance(s, (bytes, bytearray)):
        if bytes(s[:3]) == b"\xef\xbb\xbf":
            raise JsonRefused("bom")
        try:
            s = bytes(s).decode("utf-8")
        except UnicodeDecodeError as e:
            refusal = JsonRefused("not_utf8", "byte %d" % e.start)
        if refusal is not None:
            raise refusal
    elif not isinstance(s, str):
        raise JsonRefused("input_type", type(s).__name__)
    if s.startswith("\ufeff"):
        raise JsonRefused("bom")
    depth = json_nesting_depth(s)
    if depth > max_depth:
        raise JsonRefused("too_deep", "deeper than %d levels" % max_depth)
    try:
        with _RecursionHeadroom(min(depth, MAX_JSON_DEPTH)):
            value = json.loads(s, object_pairs_hook=_pairs, parse_constant=_constant, parse_float=_float,
                               parse_int=_int)
    except json.JSONDecodeError as e:              # its str is the message and the position; its .doc is not kept
        refusal = JsonRefused("trailing_data" if e.msg == "Extra data" else "not_json", "%s at %d" % (e.msg, e.pos))
    except RecursionError:                         # only with a max_depth above MAX_JSON_DEPTH
        refusal = JsonRefused("too_deep", "the parser ran out of stack")
    except JsonRefused:                            # of a hook: it is a ValueError too
        raise
    except ValueError:                             # "\u-041" there: int("-041", 16), then chr() of a negative number
        refusal = JsonRefused("not_json", "an escape \\u without four hexadecimal digits")
    if refusal is not None:
        raise refusal
    # json without its C module, up to Python 3.11, reads the four characters after \u with int(x, 16): "\u+041", "\u 041",
    # "\u0_41" and "\u" with digits of another script were "A" there, and not JSON elsewhere (RFC 8259 section 7: 4HEXDIG)
    if _ESCAPE_MAYBE.search(s) and _ESCAPE_NOT_HEX.search(s):
        raise JsonRefused("not_json", "an escape \\u without four hexadecimal digits")
    _bad_strings(value)
    return value
