# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""Is ML-DSA there? `cryptography` is imported only when asked: the core itself needs the standard library alone."""


def mldsa_private_class(level: int = 65):
    """cryptography's private key class of ML-DSA-44, -65 or -87 when the algorithm works here, else None. The import is
    not the test: the Linux wheel of cryptography 47.0.0 has the module and raises UnsupportedAlgorithm at the first key,
    and so does one built on a library without ML-DSA. None is "not checked here", never "not valid"."""
    if level not in (44, 65, 87):
        raise ValueError("ML-DSA is 44, 65 or 87")
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        return None
    cls = getattr(mldsa, "MLDSA%dPrivateKey" % level, None)
    if cls is None:
        return None
    try:
        cls.from_seed_bytes(bytes(32))
    except UnsupportedAlgorithm:
        return None
    return cls
