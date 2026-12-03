# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Deterministic P6 composite signatures for public corpus fixtures."""

import hashlib
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

_LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"


class FixtureCompositeKey:
    """Use a public 64-byte fixture seed split in P6 order."""

    def __init__(self, seed: bytes) -> None:
        if len(seed) != 64:
            raise ValueError("composite fixture seed must be 64 bytes")
        self.ml = MLDSA65PrivateKey.from_seed_bytes(seed[:32])
        self.ed = Ed25519PrivateKey.from_private_bytes(seed[32:])

    def public_bytes(self) -> bytes:
        return (
            self.ml.public_key().public_bytes_raw()
            + self.ed.public_key().public_bytes_raw()
        )

    def sign(self, message: bytes) -> bytes:
        representative = (
            b"CompositeAlgorithmSignatures2025"
            + _LABEL
            + b"\x00"
            + hashlib.sha512(message).digest()
        )
        # cryptography uses hedged ML-DSA. OpenSSL exposes deterministic signing.
        with TemporaryDirectory() as folder:
            message_file = Path(folder, "representative")
            message_file.write_bytes(representative)
            public_fixture_key = self.ml.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            key_file = Path(folder, "fixture-key.pem")
            key_file.write_bytes(public_fixture_key)
            command = [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(key_file),
                "-in",
                str(message_file),
                "-pkeyopt",
                "deterministic:1",
                "-pkeyopt",
                "context-string:" + _LABEL.decode("ascii"),
            ]
            signature = subprocess.run(
                command, stdout=subprocess.PIPE, check=True
            ).stdout
        return signature + self.ed.sign(representative)
