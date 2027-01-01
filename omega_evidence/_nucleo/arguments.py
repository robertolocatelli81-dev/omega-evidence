# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""A private key on the command line, by mistake in the place of a file's name, of a value or of a subcommand: found
before the command does anything, so that no error, receipt or log repeats it. Rule "A private key on the command line" of
README.md. An outcome is never searched nor cut: a seed and a digest have one form.

From cryptovalid `verifier.py` 0.35.1 (commit b461852), with the changes written in DIFFERENZE.md."""
import argparse
import os
import re
import sys
from typing import Collection, List, Sequence, Union

KEY_AS_ARGUMENT = ("an argument has the form of a private key (a PEM, 43 or more hexadecimal or base64 digits, a list of 31 "
                   "or more bytes): it is not repeated here, and nothing was read or written; for a file with such a name "
                   "write ./ before it")
_LEAST = 43   # characters: 32 bytes in base64
_PART = 20    # characters: a shorter piece is also a word of an error
_GAP = re.compile(r"(?<!\\)\\+[nrt]|\s")   # white space, and as JSON and repr() write it; "\\\" is read once
_PEM = re.compile(r"-----BEGIN.*?(?:-----END[^-]*-----|\Z)", re.S)   # classe-ok: C151 \Z: one match ends the text
_HEX_GROUPS = re.compile(r"(?<![^\s=:])[0-9A-Fa-f]+(?:\s+[0-9A-Fa-f]+)+(?![^\s=])")
# 32 bytes one by one: `openssl pkey -text` ("4f:5b:"), "0x4f, 0x5b", the decimal list of a Solana key file;
# 31, since the first of them can be the value of a public option
_BYTES = re.compile(r"(?<![0-9A-Za-z])(?:0x)?[0-9A-Fa-f]{1,3}(?:[:,\s]+(?:0x)?[0-9A-Fa-f]{1,3}){30,}(?![0-9A-Za-z])")
_RUN = re.compile(r"(?<![A-Za-z0-9+/=_.-])[A-Za-z0-9+/=_-]{43,}(?!\.?[A-Za-z0-9+/=_-])")   # "." beside it: a file's name
_NAME = re.compile(r"([^\s=]+)=")   # NAME=VALUE


def _is_key(run: str) -> bool:
    """43 hexadecimal digits, letters of both cases (43 random base64 digits are of one case less than once in 10**9), or a
    secret seed of Stellar (SEP-23: base32, upper case)"""
    if run.lower() != run and run.upper() != run or re.fullmatch("S[A-Z2-7]{55}", run):
        return True
    return "/" not in run and re.search("[0-9A-Fa-f]{43}", re.sub("[-_]", "", run)) is not None


def _texts(arg: str) -> List[str]:
    """What of `arg` can be a key: nothing of a path that is there, nor of a new name in a folder that is; of another name in
    such a folder the name alone (`FOLDER/a.json KEY`); of NAME=VALUE the two apart. A Windows named pipe is
    not looked at, since that takes one of its instances: it is a name in a folder that is there."""
    found: List[str] = []
    for _ in range(3):   # --option=NAME=VALUE
        pipe = os.name == "nt" and arg.replace("/", "\\").lower().startswith("\\\\.\\pipe\\")
        if not pipe and os.path.lexists(arg):
            return found
        folder, name = (arg[:9], arg[9:]) if pipe else os.path.split(arg)
        if pipe or folder.strip("/") and os.path.isdir(folder):
            if re.fullmatch(r"[\w.+~\\-]*" if pipe else r"[\w.+~-]*", name):
                return found
            arg = name
        m = _NAME.match(arg)
        if m is None:
            break
        found.append(m.group(1))
        arg = arg[m.end():]
    return [*found, arg]


def private_keys(argv: Sequence[str], public: Collection[Union[str, int]] = ()) -> List[str]:
    """The texts of `argv` (the arguments, without the program's name) with the form of a private key, without their white
    space: a command that gets any ends with its error of use, before it reads or writes, and does not repeat them.
    `public`: what the command takes as public, by the name of the option ("--pubkey": its value may have that form) or by
    the place in `argv` (an int). A PEM is found there too. Looks at the file system, for the names that are there."""
    if isinstance(argv, str):
        raise TypeError("argv is a list of str")
    texts: List[str] = []
    for i, arg in enumerate(argv):
        if not (i in public or i and argv[i - 1] in public or arg.split("=", 1)[0] in public):
            texts += _texts(arg)
    line = " ".join(texts)   # $(cat key.pem) without its quotes is many arguments
    found = _PEM.findall(" ".join(argv)) + _BYTES.findall(line)
    found += (g for g in _HEX_GROUPS.findall(line) if re.search("[A-Fa-f]", g))   # else: numbers, each an argument
    for text in texts:
        words = text.split()
        if len(words) > 1 and len({len(w) for w in words[:-1]}) == 1 and len(words[-1]) <= len(words[0]):
            found += filter(_is_key, _RUN.findall("".join(words)))   # a PEM without its BEGIN line
        found += filter(_is_key, _RUN.findall(text))
    return [k for k in (_GAP.sub("", f) for f in found) if len(k) >= _LEAST]


def repeats(text: str, keys: Sequence[str]) -> bool:
    """Whether `text` has 20 characters in a row of one of `keys` (from private_keys), however it breaks its lines"""
    flat = _GAP.sub("", text)
    parts = {flat[i:i + _PART] for i in range(len(flat) - _PART + 1)}
    return any(k[i:i + _PART] in parts for k in keys for i in range(len(k) - _PART + 1))


class KeyParser(argparse.ArgumentParser):
    """argparse for a command that takes no private key as an argument. A subclass names in `public` the options whose value
    is public; its subparsers are of the same class. A key anywhere else, and a public value an error of argparse would
    repeat, end the command with KEY_AS_ARGUMENT through error()."""
    public: Collection[str] = ()
    _argv: Sequence[str] = ()

    def parse_known_args(self, args=None, namespace=None):   # parse_args, and a parser of its subparsers, come here
        self._argv = argv = list(sys.argv[1:] if args is None else args)   # argv: another thread may parse with this parser
        if private_keys(argv, self.public):
            self.error(KEY_AS_ARGUMENT)
        return super().parse_known_args(argv, namespace)

    def error(self, message):
        super().error(KEY_AS_ARGUMENT if repeats(message, private_keys(self._argv)) else message)
