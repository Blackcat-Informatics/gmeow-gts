# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build the bounded P8 recipient snapshot examples and their private bootstraps."""

import hashlib
import hmac
import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

import gen_native_snapshot_vectors as native
from _snapshot_frames import (
    AUTHORITY,
    HEADER,
    REGISTRY,
    ROOT,
    opener,
    snapshot_frame,
)
from gts.v2.frame import _identifier, _payload_digest, decode_frame, encode_plain_frame
from gts.v2.range import RangeAccumulator
from gts.v2.rows import EmptyGraphRow, QuadRow, encode_rows
from gts.v2.signatures import key_identifier, signature_message
from gts.v2.terms import IriTerm, encode_terms

OUT = Path(__file__).resolve().parents[2] / "vectors/v2/proposals/snapshot-recipient"
SK = {role: bytes([i + 1]) * 32 for i, role in enumerate(("A", "B", "R"))}
IDS = {role: bytes([i + 17]) * 32 for i, role in enumerate(SK)}
CONTEXT = {role: bytes([i + 49]) * 12 for i, role in enumerate(SK)}
AUDIENCE = bytes([83]) * 32
HISTORY = bytes([94]) * 32


def pad(data: bytes) -> bytes:
    exponent = len(data).bit_length() - 1
    quantum = 1 << max(0, exponent - exponent.bit_length())
    return data + bytes(-len(data) % quantum)


def seal(key: bytes, ad: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    prk = hmac.digest(bytes(32), key, "sha256")
    ka, kc = (hmac.digest(prk, cbor2.dumps([1, p]) + b"\x01", "sha256") for p in (1, 2))
    sv = hmac.digest(kc, ad + plaintext, "sha256")
    return sv, AESGCMSIV(ka).encrypt(sv[:12], plaintext, ad)


def setup_ref(location: "Location") -> list[Any]:
    """The outer P1 locator of a setup frame."""
    return [
        location.identifier,
        location.start,
        location.extent,
        location.outer_decoded,
        location.ordinal,
        location.previous,
    ]


@dataclass
class Location:
    pin: bytes
    start: int
    extent: int
    decoded: int
    ordinal: int
    previous: bytes
    identifier: bytes = b""
    outer_decoded: int = 0

    def record(self, parent: int | None = None) -> list[Any]:
        return [
            self.pin,
            self.start if parent is None else parent - self.start,
            self.extent,
            self.decoded,
            self.ordinal,
            self.previous,
        ]


class Segment:
    """One short proposal segment, with the P5 accumulator over its ordinary frames."""

    def __init__(self) -> None:
        self.data = bytearray(HEADER)
        self.previous = opener()
        self.range = RangeAccumulator(self.previous)
        self.ordinal = 0
        self.keys: list[str] = []

    def append(self, kind: int, content: Sequence[object], data: bytes) -> bytes:
        fields = [
            kind,
            kind < 14 or kind == 18,
            False,
            content,
            len(data),
            _payload_digest(data),
        ]
        fid = _identifier(self.previous, b"".join(cbor2.dumps(v) for v in fields))
        encoded = cbor2.dumps([2, *fields, [1], data, fid, []])
        assert (
            decode_frame(encoded, registry_version=REGISTRY).computed_identifier(
                self.previous
            )
            == fid
        )
        self.data.extend(encoded)
        self.previous = fid
        self.range.append(fid)
        self.ordinal += 1
        return fid

    def commit(self) -> bytes:
        return self.append(14, [self.ordinal, self.range.root().digest], b"")

    def key(self, role: str) -> Location:
        self.keys.append(role)
        payload = cbor2.dumps([[[IDS[role], 1, CONTEXT[role]]], []])
        start, ordinal, previous = len(self.data), self.ordinal, self.previous
        fid = self.append(17, [1, 0], payload)
        return Location(
            _payload_digest(payload),
            start,
            len(self.data) - start,
            len(payload),
            ordinal,
            previous,
            fid,
            len(payload),
        )

    def sealed(
        self, role: str, inner_type: int, content: Sequence[object], data: bytes
    ) -> Location:
        index = self.keys.index(role)
        ordinal, previous, start = self.ordinal, self.previous, len(self.data)
        inner = [inner_type, content, len(data), _payload_digest(data), [1], data]
        ad = cbor2.dumps([opener(), IDS[role], CONTEXT[role], index, ordinal])
        sv, ciphertext = seal(SK[role], ad, pad(cbor2.dumps(inner)))
        fid = self.append(18, [index, ordinal, sv], ciphertext)
        return Location(
            _payload_digest(data),
            start,
            len(self.data) - start,
            len(data),
            ordinal,
            previous,
            fid,
            len(ciphertext),
        )


def terms(names: list[str], base: int) -> tuple[list[object], bytes]:
    return encode_terms(
        [IriTerm(("https://example.org/" + name).encode()) for name in names],
        id_base=base,
    )


def signed_statement(statement: list[Any], key: Ed25519PrivateKey) -> bytes:
    raw = snapshot_frame(opener(), AUTHORITY, statement)
    frame = decode_frame(raw, registry_version=REGISTRY)
    issuer = statement[2]
    signature = key.sign(signature_message(1, issuer, opener(), frame.identifier))
    assert raw[-1:] == b"\x80"
    signed = raw[:-1] + cbor2.dumps([[1, issuer, signature]])
    tree = RangeAccumulator(opener())
    tree.append(frame.identifier)
    return (
        HEADER
        + signed
        + encode_plain_frame(frame.identifier, 14, [1, tree.root().digest], b"")
    )


def fixture() -> tuple[dict[str, bytes], dict[str, Any]]:
    source = Segment()
    source.append(1, *terms(["public", "p", "value"], 0))
    source.append(*encode_rows([QuadRow(0, 1, 2)]))
    public = source.commit()
    source.key("A")
    source.sealed("A", 1, *terms(["a", "z", "empty"], 3))
    source.sealed("A", *encode_rows([QuadRow(3, 1, 4)]))
    source.sealed("A", *encode_rows([EmptyGraphRow(5)]))
    partial = source.commit()
    source.key("B")
    source.sealed("B", 7, [1], cbor2.dumps([[2, [[1, 0], [1, 1], [1, 2], [1]]]]))
    final = source.commit()

    # The later fold's visible projection is the native tiny dataset after the
    # public row is suppressed. Reuse the native inline packing.
    built: dict[str, bytes] = {}
    tiny = native.tiny_packings(built)
    manifest = decode_frame(
        built["tiny-inline.bin"], tiny["inline"]["start"], registry_version=REGISTRY
    )
    projection = bytes.fromhex(tiny["dataset_digest"])
    caps: list[Any] = [1, list(range(6)), []]
    publication = Segment()
    keys_setup = publication.key("R")
    block = publication.sealed("R", 11, [], bytes(manifest.stored_payload))
    first_use = block
    key = Ed25519PrivateKey.from_private_bytes(bytes([106]) * 32)
    pubkey = key.public_key().public_bytes_raw()
    issuer = key_identifier(1, pubkey)
    statement = [
        "gts2 recipient snapshot derivation",
        1,
        issuer,
        HISTORY,
        [1, final],
        [1, 1],
        [2, AUDIENCE],
        [1],
        caps,
        [1, projection],
        block.pin,
    ]
    signed = signed_statement(statement, key)
    authority = publication.sealed("R", 11, [], cbor2.dumps([AUTHORITY, signed]))
    parent = len(publication.data)
    binding = [
        1,
        AUDIENCE,
        HISTORY,
        [1, final],
        [1, 1],
        [1, projection],
        caps,
        block.record(parent),
        [2, authority.record(parent)],
    ]
    root = publication.sealed("R", 11, [], cbor2.dumps([ROOT, binding]))
    commit = publication.commit()
    publication_bytes = bytes(publication.data)
    transport = hashlib.sha256(publication_bytes).digest()
    bootstrap = [
        1,
        transport,
        opener(),
        IDS["R"],
        CONTEXT["R"],
        AUDIENCE,
        commit,
        root.record(),
        [setup_ref(keys_setup), setup_ref(first_use)],
    ]
    materials = {
        "source_selectors": {
            "public": public.hex(),
            "analysis": partial.hex(),
            "final": final.hex(),
        },
        "segment_keys": {
            r: {"id": IDS[r].hex(), "context": CONTEXT[r].hex(), "test_key": k.hex()}
            for r, k in SK.items()
        },
        "bootstrap": cbor2.dumps(bootstrap).hex(),
        "history": HISTORY.hex(),
        "audience": AUDIENCE.hex(),
        "dataset_digest": projection.hex(),
        "certifier_public_key": pubkey.hex(),
        "certifier_key_id": issuer.hex(),
    }
    return {
        "source.bin": bytes(source.data),
        "publication.bin": publication_bytes,
    }, materials


if __name__ == "__main__":
    files, material = fixture()
    files["materials.json"] = (json.dumps(material, indent=2) + "\n").encode()
    for name, data in files.items():
        (OUT / name).write_bytes(data)
    (OUT / "SHA256SUMS").write_text(
        "".join(
            f"{hashlib.sha256((OUT / name).read_bytes()).hexdigest()}  {name}\n"
            for name in sorted([*files, "cases.json", "INDEX.md"])
        )
    )
