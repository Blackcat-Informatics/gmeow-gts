# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Write the sealed, signed release that carries P12 state assets.

This is fixture tooling. The shipped engine writes only the current generation.

The release is one segment: a keys frame, one sealed pack of the assets, one
sealed member index, one sealed terms frame binding `urn:handoff:` names, one
sealed bindings frame and a commit carrying a direct P6 signature. The caller
supplies the segment key, its context, the signer's key identifier and a
signing function. The writer holds no private key.
"""

import hmac
from collections.abc import Callable, Sequence
from dataclasses import dataclass

import cbor2
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV

from gts.v2.frame import _identifier, _payload_digest
from gts.v2.header import decode_header
from gts.v2.range import RangeAccumulator
from gts.v2.rebuild import unit_digest
from gts.v2.sealed import SegmentKey
from gts.v2.signatures import signature_message
from gts.v2.state_image import Pin, octets, require
from gts.v2.state_slots import pin_record
from gts.v2.terms import IriTerm, encode_terms

REGISTRY = 3
LEGACY_REGISTRY = 2


def header(registry: int) -> bytes:
    return cbor2.dumps([1, 2, registry, 1, [1], [1], [1]])


NAMESPACE = "urn:handoff:"
_COMPOSITE = 2
# Inner frame types of a sealed frame (P8 section 3.2).
_TERMS, _BINDINGS, _PACK, _MEMBERS = 1, 6, 9, 10


@dataclass(frozen=True, slots=True)
class WrittenRelease:
    """An immutable prefix and the identity an independent verifier admits."""

    prefix: bytes
    release: bytes
    assets: dict[str, Pin]


def definition_record(
    *,
    instance: bytes,
    epoch: int,
    schema: Pin,
    layout: Pin,
    initial: Pin,
    pages: Sequence[int],
    key_id: bytes | None,
    migration: Pin | None,
) -> bytes:
    """Encode a P12-3 definition. Epoch zero has no migration."""
    protection = ["clear", [1]] if key_id is None else ["private", [2, key_id]]
    return cbor2.dumps(
        [
            "gts2 state",
            1,
            instance,
            epoch,
            pin_record(schema),
            pin_record(layout),
            pin_record(initial),
            list(pages),
            protection,
            [1] if migration is None else [2, pin_record(migration)],
        ]
    )


def migration_record(definition: Pin, manifest: Pin, initial: Pin) -> bytes:
    """Bind the preceding definition and manifest to the new initial image."""
    return cbor2.dumps(
        [pin_record(definition), pin_record(manifest), pin_record(initial)]
    )


def _pad(data: bytes) -> bytes:
    """Pad with zero bytes to the padme length (P8 section 6.5)."""
    exponent = len(data).bit_length() - 1
    quantum = 1 << max(0, exponent - exponent.bit_length())
    return data + bytes(-len(data) % quantum)


class _Segment:
    def __init__(self, key: SegmentKey, context: bytes, registry: int) -> None:
        opener = decode_header(header(registry)).identifier
        if opener is None:
            raise ValueError("unsupported header")
        self.opener = opener
        self.data = bytearray(header(registry))
        self.previous = opener
        self.range = RangeAccumulator(opener)
        self.ordinal = 0
        self.key = key
        self.context = context
        prk = hmac.digest(bytes(32), key.segment_key, "sha256")
        self._aead, self._commit = (
            hmac.digest(prk, cbor2.dumps([1, purpose]) + b"\x01", "sha256")
            for purpose in (1, 2)
        )

    def put(
        self,
        kind: int,
        content: Sequence[object],
        payload: bytes,
        *,
        sign: Callable[[bytes], list[object]] | None = None,
    ) -> bytes:
        fields = [
            kind,
            kind < 14 or kind == 18,
            False,
            list(content),
            len(payload),
            _payload_digest(payload),
        ]
        identifier = _identifier(
            self.previous, b"".join(cbor2.dumps(v) for v in fields)
        )
        signatures = [] if sign is None else [sign(identifier)]
        self.data.extend(
            cbor2.dumps([2, *fields, [1], payload, identifier, signatures])
        )
        self.previous = identifier
        self.range.append(identifier)
        self.ordinal += 1
        return identifier

    def seal(self, inner_type: int, content: Sequence[object], payload: bytes) -> None:
        inner = [
            inner_type,
            list(content),
            len(payload),
            _payload_digest(payload),
            [1],
            payload,
        ]
        self.seal_encoded(cbor2.dumps(inner))

    def seal_encoded(self, inner: bytes) -> None:
        """Seal the encoded inner record `inner`, which this writer does not judge."""
        plain = _pad(inner)
        ad = cbor2.dumps([self.opener, self.key.key_id, self.context, 0, self.ordinal])
        verifier = hmac.digest(self._commit, ad + plain, "sha256")
        sealed = AESGCMSIV(self._aead).encrypt(verifier[:12], plain, ad)
        self.put(18, [0, self.ordinal, verifier], sealed)


def write_release(
    assets: Sequence[tuple[str, bytes]],
    *,
    segment_key: SegmentKey,
    context: bytes,
    signer: bytes,
    sign: Callable[[bytes], bytes],
    registry: int = REGISTRY,
) -> WrittenRelease:
    """Write one sealed release binding each asset under `urn:handoff:<name>`.

    `assets` lists names and complete P4 bodies in pack order. Each name is
    bound once to the unit digest of its body. Equal bodies share one member.
    `sign` receives the P6 signature subject of the commit and returns the
    composite signature value of the key named by `signer`. Raise
    `InvalidState` for a repeated name, an empty body or an unknown registry.

    `registry` names the opener's generation. A new segment opens at registry 3
    (P2-15). Registry 2 is a legacy path that only reproduces the corpus
    prefixes byte for byte. Do not use it for a new release.
    """
    octets(context, 32)
    octets(signer)
    names = [name for name, _ in assets]
    require(assets and len(set(names)) == len(names))
    require(all(body for _, body in assets))
    require(registry in (REGISTRY, LEGACY_REGISTRY))
    segment = _Segment(segment_key, context, registry)
    segment.put(17, [1, 0], cbor2.dumps([[[segment_key.key_id, 1, context]], []]))
    # One member for each distinct body, in order of first use.
    members: dict[bytes, bytes] = {}
    for _, body in assets:
        members.setdefault(unit_digest(body), body)
    digests = list(members)
    bodies = list(members.values())
    directory = [[2, [d, [1]], len(b)] for d, b in members.items()]
    pack = segment.ordinal
    segment.seal(
        _PACK,
        [len(bodies), sum(len(b) for b in bodies)],
        cbor2.dumps([directory, b"".join(bodies)]),
    )
    entries = sorted([d, pack, i] for i, d in enumerate(digests))
    segment.seal(_MEMBERS, [0, len(entries)], cbor2.dumps(entries))
    # Restart every term so that no name shares a prefix with another.
    content, payload = encode_terms(
        [IriTerm((NAMESPACE + n).encode()) for n in names], restart_group=1
    )
    segment.seal(_TERMS, content, payload)
    bindings = [
        [[1, i], [1, [1, unit_digest(body)]]] for i, (_, body) in enumerate(assets)
    ]
    segment.seal(_BINDINGS, [len(bindings)], cbor2.dumps(bindings))
    release = segment.put(
        14,
        [segment.ordinal, segment.range.root().digest],
        b"",
        sign=lambda identifier: [
            _COMPOSITE,
            signer,
            sign(signature_message(_COMPOSITE, signer, segment.opener, identifier)),
        ],
    )
    return WrittenRelease(
        bytes(segment.data),
        release,
        {n: Pin.of(b) for n, b in assets},
    )
