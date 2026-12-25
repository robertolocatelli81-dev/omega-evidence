# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""Ed448 public keys of small and mixed order, standard library only (0.9.0).

RFC 8032 5.2.7 lets a verifier check [4][S]B = [4]R + [4][k]A'. OpenSSL 3.0.22 (through `openssl verify` and through
`cryptography` 50.0.1) takes, on every message, the signature R = (1, 0), S = 0 under the key (1, 0) or (-1, 0), the two
points of order 4: measured on 2026-12-22, README.md "Ed448 keys". The rule, applied to a key before any equation:
the 57 octets decode as RFC 8032 5.2.3 says (y < p; x = 0 with the sign bit set refused), [4]A is not the neutral point
(the four points of order 1, 2 and 4) and [L]A is the neutral point (no key of mixed order).

Written from RFC 8032 5.2 (constants, 5.2.3 decoding, 5.2.4 addition on the untwisted curve, which is complete there).
One scalar multiplication by L per key; not constant time: public values only."""
p = 2 ** 448 - 2 ** 224 - 1
L = 2 ** 446 - 13818066809895115352007386748515426880336692474882178609894547503885   # RFC 8032 5.2
d = p - 39081
NEUTRAL = (0, 1, 1)


def decode(enc):
    """RFC 8032 5.2.3: projective coordinates (X, Y, Z), or None when the 57 octets are not a point."""
    if not isinstance(enc, (bytes, bytearray)) or len(enc) != 57:
        return None
    n = int.from_bytes(bytes(enc), "little")
    x_0, y = n >> 455, n & ((1 << 455) - 1)
    if y >= p:   # also the bits 448 to 454 of the last octet, which RFC 8032 wants zero
        return None
    u, v = (y * y - 1) % p, (d * y * y - 1) % p
    x = pow(u * pow(v, p - 2, p), 2 ** 446 - 2 ** 222, p)   # (p + 1) / 4: the square root of u/v when there is one
    if v * x * x % p != u:
        return None
    if x == 0 and x_0 == 1:
        return None
    if x % 2 != x_0:
        x = p - x
    return (x, y, 1)


def encode(P):
    X, Y, Z = P
    zi = pow(Z, p - 2, p)
    x, y = X * zi % p, Y * zi % p
    return (y | ((x & 1) << 455)).to_bytes(57, "little")


def add(P1, P2):
    """RFC 8032 5.2.4."""
    X1, Y1, Z1 = P1
    X2, Y2, Z2 = P2
    a = Z1 * Z2 % p
    b = a * a % p
    c, dd = X1 * X2 % p, Y1 * Y2 % p
    e = d * c * dd % p
    f, g = (b - e) % p, (b + e) % p
    h = (X1 + Y1) * (X2 + Y2) % p
    return (a * f * (h - c - dd) % p, a * g * (dd - c) % p, f * g % p)


def scalar_mul(k, P):
    R = NEUTRAL
    for bit in format(k, "b"):
        R = add(R, R)
        if bit == "1":
            R = add(R, P)
    return R


def is_neutral(P):
    X, Y, Z = P   # reduced modulo p by decode and add
    return X == 0 and Y == Z


def key_problem(pub):
    """None when the 57-octet key is usable; else key_not_decodable, small_order_key or mixed_order_key."""
    A = decode(pub)
    if A is None:
        return "key_not_decodable"
    if is_neutral(scalar_mul(4, A)):
        return "small_order_key"
    if not is_neutral(scalar_mul(L, A)):
        return "mixed_order_key"
    return None
