# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Fixed slot envelopes and private protection for P12 working files."""

import hmac
import secrets
from dataclasses import dataclass, field
from typing import Protocol

import cbor2
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .frame import _identifier, _payload_digest
from .state_image import Pin, octets, require


class KeyLedger(Protocol):
    """Atomic per-secret accounting in nonrollbackable host storage.

    Reservations survive failure. Deny unknown, exhausted or unavailable
    counters before key use. Successful opens release only their own reservation.
    """

    def reserve_encryptions(self, count: int) -> None: ...
    def reserve_failed_open(self) -> None: ...
    def release_successful_open(self) -> None: ...


@dataclass(frozen=True, slots=True)
class Protection:
    key_id: bytes
    secret: bytes = field(repr=False)
    ledger: KeyLedger = field(repr=False)

    def __post_init__(self) -> None:
        octets(self.secret)
        octets(self.key_id)


@dataclass(frozen=True, slots=True)
class Resources:
    """Maximum cumulative operation costs, in bytes or primitive calls."""

    read: int
    write: int
    hashed: int
    crypto: int


@dataclass(slots=True)
class Meter:
    limits: Resources
    read: int = 0
    write: int = 0
    hashed: int = 0
    crypto: int = 0
    # Successful protected opens and their protected payload bytes.
    opened: int = 0
    opened_bytes: int = 0

    def reserve(self, **amounts: int) -> None:
        for name, amount in amounts.items():
            total = getattr(self, name) + amount
            if total > getattr(self.limits, name):
                raise OverflowError(name, total)

    def debit(self, **amounts: int) -> None:
        self.reserve(**amounts)
        for name, amount in amounts.items():
            setattr(self, name, getattr(self, name) + amount)


def pin_record(pin: Pin) -> list[object]:
    return [[1, pin.digest], pin.size]


@dataclass(frozen=True, slots=True)
class Slot:
    offset: int
    prefix: bytes
    middle: bytes
    plain_size: int
    size: int
    opener: bytes
    aad: bytes

    @classmethod
    def at(
        cls,
        offset: int,
        opener: bytes,
        release: bytes,
        definition: Pin,
        revision: int,
        bank: int,
        index: int,
        plain_size: int,
        protection: Protection | None,
    ) -> "Slot":
        size = (
            plain_size if protection is None else (plain_size + 255) // 256 * 256 + 80
        )
        content = [revision, release, pin_record(definition), bank, index, size]
        prefix = (
            b"\x8b\x02\x17\xf4\xf5"
            + cbor2.dumps(content)
            + cbor2.dumps(size)
            + b"\x58\x20"
        )
        head = cbor2.dumps(size)
        middle = b"\x81\x01" + bytes([head[0] | 0x40]) + head[1:]
        aad = (
            cbor2.dumps(["gts2 private page", opener, content, protection.key_id])
            if protection
            else b""
        )
        return cls(offset, prefix, middle, plain_size, size, opener, aad)

    @property
    def digest_at(self) -> int:
        return self.offset + len(self.prefix)

    @property
    def payload_at(self) -> int:
        return self.digest_at + 32 + len(self.middle)

    @property
    def id_at(self) -> int:
        return self.payload_at + self.size + 2

    @property
    def end(self) -> int:
        return self.id_at + 33

    def check_shape(self, raw: bytes) -> None:
        require(raw[self.offset : self.digest_at] == self.prefix)
        require(raw[self.digest_at + 32 : self.payload_at] == self.middle)
        require(raw[self.id_at - 2 : self.id_at] == b"\x58\x20")
        require(raw[self.end - 1 : self.end] == b"\x80")

    @property
    def hash_cost(self) -> int:
        # P1 frame hashes include the record head, opener and six identity fields.
        return self.size + 35 + len(self.prefix) - 2 + 32

    @property
    def protection_cost(self) -> int:
        # HKDF extract, three expand blocks, AEAD and the outer commitment.
        return (
            (
                32
                + 3 * (len(self.aad) + 1)
                + 64
                + len(self.aad)
                + self.size
                - 80
                + len(self.aad)
                + self.size
                - 32
            )
            if self.aad
            else 0
        )

    def _keys(self, secret: bytes, salt: bytes, meter: Meter) -> bytes:
        meter.debit(crypto=4, hashed=32 + 3 * (len(self.aad) + 1) + 64)
        return HKDF(SHA256(), 76, salt, self.aad).derive(secret)

    def _identity(self, stored: bytes, meter: Meter) -> tuple[bytes, bytes]:
        meter.debit(hashed=self.hash_cost, crypto=2)
        digest = _payload_digest(stored)
        return digest, _identifier(self.opener, self.prefix[2:] + digest)

    def open(
        self, raw: bytes, key: Protection | None, meter: Meter
    ) -> tuple[bytes, bytes] | None:
        """Return None only for a failed integrity check, never for a denied read."""
        stored = raw[self.payload_at : self.id_at - 2]
        digest, identifier = self._identity(stored, meter)
        if (
            digest != raw[self.digest_at : self.digest_at + 32]
            or identifier != raw[self.id_at : self.id_at + 32]
        ):
            return None
        if key is None:
            require(not self.aad)
            return stored, identifier
        require(self.aad)
        meter.reserve(crypto=6, hashed=self.protection_cost)
        key.ledger.reserve_failed_open()
        material = self._keys(key.secret, stored[:32], meter)
        meter.debit(crypto=1, hashed=len(self.aad) + self.size - 32)
        tag = hmac.digest(material[44:], self.aad + stored[:-32], "sha256")
        if not hmac.compare_digest(tag, stored[-32:]):
            return None
        meter.debit(crypto=1, hashed=len(self.aad) + self.size - 80)
        try:
            clear = AESGCMSIV(material[:32]).decrypt(
                material[32:44], stored[32:-32], self.aad
            )
        except InvalidTag:
            return None
        if any(clear[self.plain_size :]):
            return None
        key.ledger.release_successful_open()
        meter.opened += 1
        meter.opened_bytes += self.size
        return clear[: self.plain_size], identifier

    def prepare(
        self, clear: bytes, key: Protection | None, meter: Meter
    ) -> tuple[bytes, bytes, bytes]:
        """Encode after the caller reserves the entire transaction's encryptions."""
        require(len(clear) == self.plain_size and bool(self.aad) == (key is not None))
        stored = clear
        if key is not None:
            meter.reserve(crypto=8, hashed=self.protection_cost + self.hash_cost)
            salt = secrets.token_bytes(32)
            material = self._keys(key.secret, salt, meter)
            meter.debit(crypto=1, hashed=len(self.aad) + self.size - 80)
            sealed = AESGCMSIV(material[:32]).encrypt(
                material[32:44], clear.ljust(self.size - 80, b"\0"), self.aad
            )
            meter.debit(crypto=1, hashed=len(self.aad) + self.size - 32)
            stored = (
                salt
                + sealed
                + hmac.digest(material[44:], self.aad + salt + sealed, "sha256")
            )
        digest, identifier = self._identity(stored, meter)
        return digest, stored, identifier

    def envelope(self, parts: tuple[bytes, bytes, bytes]) -> bytes:
        digest, stored, identifier = parts
        return (
            self.prefix
            + digest
            + self.middle
            + stored
            + b"\x58\x20"
            + identifier
            + b"\x80"
        )
