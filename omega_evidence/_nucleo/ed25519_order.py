#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""Ed25519 points of small and mixed order, standard library only.

The code of pq-scitt's `src/pq_scitt/ed25519_order.py` (Apache-2.0, same author), which is cryptovalid-opencore's
`ed25519_order.py` of 0.21.0 (AGPL-3.0-or-later there, same author), with one change: `strict_problem` answers
key_not_decodable for a key that is not bytes or bytearray BEFORE it reads the cache (there, with a cache, None or a
str raised TypeError and a list or a memoryview of a good key found that key's None). From 0.7.0 the works copy it
from here by nucleo_sync.py instead of writing their own lists of small-order keys.

RFC 8032 5.1.7 lets a verifier use the cofactorless or the cofactored equation; libraries differ on keys and R values
outside the subgroup of order L. Measured 14/10/2026 on the 12 classes of novifinancial/ed25519-speccheck rebuilt on
ledger entries (cryptovalid-opencore): OpenSSL through `cryptography`, Node, Go's crypto/ed25519 and swift-crypto
verified six of them (a key or an R of small order, a key of mixed order, a key with x = 0 and the sign bit set), the
JDK four. The rules here, applied before the library's equation:

- the public key decodes as RFC 8032 5.1.3 says (y < p; x = 0 with the sign bit set refused), is not of small order
  ([8]A is not the neutral point) and lies in the subgroup of order L ([L]A is the neutral point);
- R decodes the same way and is not of small order. An R of mixed order needs no check: with A in the subgroup,
  S*B = R + k*A puts R in it too, so the cofactorless equation refuses it. A library on the cofactored equation
  accepts it: these rules do not make such a library agree with the others on that R.

One scalar multiplication by L per distinct key (callers cache it), three doublings per R. With PyNaCl installed
(optional), a key libsodium's crypto_core_ed25519_is_valid_point takes needs no multiplication here: see NATIVE.
Written from RFC 8032 5.1 (constants, 5.1.3 decoding, 5.1.4 addition). Not constant time: public values only."""
p = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493   # the order of the base point (RFC 8032 section 3)
d = (-121665 * pow(121666, p - 2, p)) % p
_I = pow(2, (p - 1) // 4, p)
NEUTRAL = (0, 1, 1, 0)


def decode(enc):
    """RFC 8032 5.1.3: extended coordinates, or None when the 32 octets are not a point."""
    if not isinstance(enc, (bytes, bytearray)) or len(enc) != 32:
        return None
    n = int.from_bytes(bytes(enc), "little")
    x_0, y = n >> 255, n & ((1 << 255) - 1)
    if y >= p:
        return None
    u, v = (y * y - 1) % p, (d * y * y + 1) % p
    x = u * pow(v, 3, p) * pow(u * pow(v, 7, p), (p - 5) // 8, p) % p
    vxx = v * x * x % p
    if vxx == u:
        pass
    elif vxx == (-u) % p:
        x = x * _I % p
    else:
        return None
    if x == 0 and x_0 == 1:
        return None
    if x % 2 != x_0:
        x = p - x
    return (x, y, 1, x * y % p)


def encode(P):
    X, Y, Z, _ = P
    zi = pow(Z, p - 2, p)
    x, y = X * zi % p, Y * zi % p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def add(P1, P2):
    """RFC 8032 5.1.4."""
    X1, Y1, Z1, T1 = P1
    X2, Y2, Z2, T2 = P2
    a, b = (Y1 - X1) * (Y2 - X2) % p, (Y1 + X1) * (Y2 + X2) % p
    c, dd = T1 * 2 * d * T2 % p, Z1 * 2 * Z2 % p
    e, f, g, h = b - a, dd - c, dd + c, b + a
    return (e * f % p, g * h % p, f * g % p, e * h % p)


def scalar_mul(k, P):
    R = NEUTRAL
    for i in range(k.bit_length() - 1, -1, -1):
        R = add(R, R)
        if (k >> i) & 1:
            R = add(R, P)
    return R


def is_neutral(P):
    X, Y, Z, _ = P
    return X % p == 0 and (Y - Z) % p == 0


def _native_or_none(valid):
    """`valid` (libsodium's crypto_core_ed25519_is_valid_point) if it answers as key_problem on 17 keys known here:
    the base point taken; the 8 points of order dividing 8, the base point plus each of the 7 not neutral, and an
    encoding with y >= p refused. A library that answers otherwise is not used (None): key_problem then works in Python
    alone. libsodium before 1.0.21 (PyNaCl up to 1.6.1) takes B + (0, -1), a key of mixed order: it is not used."""
    if valid is None:
        return None
    b = (4 * pow(5, p - 2, p) % p).to_bytes(32, "little")   # RFC 8032 5.1: B, y = 4/5
    t = decode(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))   # of order 8
    refused, T = [(p + 1).to_bytes(32, "little"), encode(NEUTRAL)], t
    for _ in range(7):   # the multiples of t: every point of order 2, 4 or 8, alone and added to B
        refused += [encode(T), encode(add(decode(b), T))]
        T = add(T, t)
    try:
        ok = valid(b) and not any(valid(k) for k in refused)
    except Exception:   # a library that raises on one of the keys is not used
        return None
    return valid if ok else None


try:   # optional, PyNaCl >= 1.6.2 (libsodium): about 17 times faster on a key in the subgroup; the rules stay here
    from nacl.bindings import crypto_core_ed25519_is_valid_point as _valid
except Exception:
    _valid = None
NATIVE = _native_or_none(_valid)


def key_problem(pub):
    """None when the 32-octet key is usable; else key_not_decodable, small_order_key or mixed_order_key.
    With NATIVE, a key it takes (canonical, on the curve, not of small order, in the subgroup of order L) is None
    without the scalar multiplication; any other key is answered here, so that the reason is the one written below."""
    if NATIVE is not None and isinstance(pub, (bytes, bytearray)) and len(pub) == 32 and NATIVE(bytes(pub)):
        return None
    A = decode(pub)
    if A is None:
        return "key_not_decodable"
    if is_neutral(scalar_mul(8, A)):
        return "small_order_key"
    if not is_neutral(scalar_mul(L, A)):
        return "mixed_order_key"
    return None


def r_problem(sig):
    """None when R (the first 32 octets of a 64-octet signature) decodes and is not of small order."""
    R = decode(bytes(sig[:32])) if isinstance(sig, (bytes, bytearray)) and len(sig) == 64 else None
    if R is None:
        return "r_not_decodable"
    return "small_order_r" if is_neutral(scalar_mul(8, R)) else None


def strict_problem(pub, sig, key_cache=None):
    """The first of key_problem / r_problem that applies, or None; key_cache (a dict) memoises key_problem."""
    if not isinstance(pub, (bytes, bytearray)):   # before bytes(pub): bytes(list(key)) is the key, bytes(32) is 32 zeros
        return "key_not_decodable"
    if key_cache is not None and bytes(pub) in key_cache:
        kp = key_cache[bytes(pub)]
    else:
        kp = key_problem(pub)
        if key_cache is not None:
            key_cache[bytes(pub)] = kp
    return kp or r_problem(sig)
