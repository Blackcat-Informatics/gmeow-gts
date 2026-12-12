# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Scoped P12 verification for an immutable release and direct P4 observations."""

from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

import cbor2

from ._certification_cms import (
    CertificationTime,
    CertificationTrust,
    OpenSSLVerification,
)
from .access import Access
from .authentication import SignatureResult
from .budget import WorkBudget
from .certification import CertificationLimits, verify_certifications
from .content import ContentCapacity, ContentRead, read_content
from .dictionary import Iri
from .frame import Frame
from .records import BlobReference
from .sealed import RecipientKey, SealingInput
from .signatures import HeldKey
from .state_image import (
    Field,
    InvalidState,
    Pin,
    UnsupportedState,
    fields,
    label,
    number,
    octets,
    record,
    require,
    validate_image,
)

type Grants = tuple[tuple[int, int, int], ...]


@dataclass(frozen=True, slots=True)
class Head:
    instance: bytes
    epoch: int
    generation: int
    manifest: Pin

    def __post_init__(self) -> None:
        octets(self.instance)
        number(self.epoch)
        number(self.generation)

    def compare(self, current: "Head|None") -> str:
        if current is None:
            return "unknown"
        if self.instance != current.instance:
            return "invalid"
        here = (self.epoch, self.generation)
        there = (current.epoch, current.generation)
        if here != there:
            return "stale" if here < there else "unknown"
        return "current" if self.manifest == current.manifest else "invalid"


@dataclass(frozen=True, slots=True)
class Scope:
    instance: bytes
    epoch: int
    fields: Grants
    predicate: str | None
    purpose: str
    audience: bytes
    policy: Pin
    version: str


@dataclass(frozen=True, slots=True)
class Grant:
    key_id: bytes
    role: str
    scope: Scope
    valid_from: datetime
    valid_until: datetime


@dataclass(frozen=True, slots=True)
class Admission:
    """All pins, required evidence and trust decisions come from outside the file."""

    release: bytes
    definition: Pin
    schema: Pin
    layout: Pin
    image: Pin
    head: Head
    scope: Scope
    policy_iri: str
    required: tuple[Pin, ...] = ()
    require_current: bool = False
    require_time: bool = False


@dataclass(frozen=True, slots=True)
class Delivery:
    """Externally admitted audience, original member pin and recipient key."""

    audience: bytes
    member: Pin
    recipient: RecipientKey | None


@dataclass(frozen=True, slots=True)
class TimeEvidence:
    """The exact P11 suffix, offline trust and verification resources."""

    suffix: bytes
    trust: CertificationTrust
    provider: OpenSSLVerification
    limits: CertificationLimits


@dataclass(frozen=True, slots=True)
class Judgment:
    image: str
    scope: str
    signature: str
    authority: str
    outcome: str
    claimed_time: tuple[int, int] | None
    verified_at: datetime
    independent_time: CertificationTime | None
    freshness: str
    completeness: str
    missing: tuple[Pin, ...]
    accepted: bool
    signer: bytes | None
    role: str | None
    statement: Pin | None


@dataclass(frozen=True, slots=True)
class Limits:
    input_bytes: int
    field_elements: int
    statements: int
    read: ContentCapacity
    pages: int = 4096
    fields: int = 4096
    references: int = 65536
    decoded_bytes: int = 1 << 28
    bytes_hashed: int = 1 << 20
    cryptographic_operations: int = 1


@dataclass(slots=True)
class Usage:
    """Operation charges outside P7 and P11. Supply a fresh instance per call."""

    input_bytes: int = 0
    decoded_bytes: int = 0
    fields: int = 0
    field_elements: int = 0
    pages: int = 0
    references: int = 0
    statements: int = 0
    bytes_hashed: int = 0
    cryptographic_operations: int = 0

    def debit(self, limits: Limits, resource: str, count: int) -> None:
        total = getattr(self, resource) + count
        if total > getattr(limits, resource):
            raise OverflowError(resource, total)
        setattr(self, resource, total)


def _time(
    body: bytes, evidence: TimeEvidence | None, at: datetime
) -> CertificationTime | None:
    if evidence is None:
        return None
    require(evidence.trust.policy == 2)
    result = verify_certifications(
        body + evidence.suffix,
        evidence.trust,
        evidence.provider,
        limits=evidence.limits,
        verification_time=at,
    )
    if (
        result.status != "certified"
        or result.head is None
        or result.head.offset != len(body)
    ):
        raise InvalidState("certification does not cover the observation prefix")
    require(result.time is not None)
    return result.time


def _release(
    read: ContentRead, admit: Admission, usage: Usage, limits: Limits
) -> tuple[dict[Pin, bytes], bool]:
    fold = read.fold
    if fold is None:
        raise InvalidState("missing release fold")
    bound: dict[str, set[bytes]] = {}
    for binding in fold.visible_dataset.bindings:
        usage.debit(limits, "references", 1)
        if not isinstance(binding.term, int):
            continue
        term = fold.terms.term(binding.term)
        ref = binding.referent
        if (
            isinstance(term, Iri)
            and isinstance(ref, BlobReference)
            and ref.algorithm == 1
        ):
            bound.setdefault(term.text, set()).add(ref.digest)
    policy_bound = bound.get(admit.policy_iri) == {admit.scope.policy.digest}
    names = {name for names in bound.values() for name in names}
    assets: dict[Pin, bytes] = {}
    for blob in fold.visible_dataset.blob_declarations:
        if blob.location.segment == 0 and blob.name[0] == 1 and blob.name[1] in names:
            usage.debit(limits, "decoded_bytes", blob.length)
            body = blob.bytes()
            if body is not None:
                assets[Pin(blob.name[1], len(body))] = body
    return assets, policy_bound


def _check_image(
    admit: Admission,
    manifest: bytes,
    assets: dict[Pin, bytes],
    images: dict[Pin, bytes],
    limits: Limits,
    usage: Usage,
) -> tuple[Head, dict[int, Field]]:
    def get(pin: Pin) -> bytes:
        usage.debit(limits, "references", 1)
        if pin not in assets:
            raise InvalidState("missing bound release asset")
        return assets[pin]

    m = fields(record(manifest), 12)
    require(m[0] == "gts2 frozen state" and number(m[1]) == 1)
    usage.debit(limits, "bytes_hashed", len(manifest))
    usage.debit(limits, "cryptographic_operations", 1)
    head = Head(m[4], m[5], m[8], Pin.of(manifest))
    require(octets(m[2]) == admit.release and Pin.parse(m[3]) == admit.definition)
    require(Pin.parse(m[6]) == admit.schema and Pin.parse(m[7]) == admit.layout)
    image = Pin.parse(m[9])
    require(image == admit.image and image in images)
    if cbor2.dumps(m[10:]) != cbor2.dumps([[1], [1]]):
        raise UnsupportedState("graph and projection dependencies")
    definition = fields(record(get(admit.definition)), 10)
    require(definition[0] == "gts2 state" and number(definition[1]) == 1)
    require(
        octets(definition[2]) == head.instance and number(definition[3]) == head.epoch
    )
    require(Pin.parse(definition[4]) == admit.schema)
    require(Pin.parse(definition[5]) == admit.layout)
    if head.epoch:
        raise UnsupportedState("migrated state")
    require(cbor2.dumps(definition[9]) == cbor2.dumps([1]))
    protection, key = fields(definition[8], 2)
    if protection == "private":
        tag, key_id = fields(key, 2)
        require(number(tag) == 2)
        octets(key_id)
    else:
        require(protection == "clear" and cbor2.dumps(key) == cbor2.dumps([1]))
    initial = Pin.parse(definition[6])
    if head.generation == 0:
        require(image == initial)
    get(initial)
    objects = {pin.digest for pin in assets}
    schema, layout = get(admit.schema), get(admit.layout)

    def validate(body: bytes) -> dict[int, Field]:
        pages = definition[7]
        require(type(pages) is list)
        usage.debit(limits, "pages", len(pages))
        return validate_image(
            body,
            pages,
            schema,
            layout,
            get,
            objects,
            max_elements=limits.field_elements - usage.field_elements,
            debit=lambda resource, n: usage.debit(limits, resource, n),
        )

    result = validate(images[image])
    if image != initial:
        validate(get(initial))
    return head, result


def _scope(s: list[Any], head: Head, table: dict[int, Field]) -> Scope:
    grants = s[3]
    require(type(grants) is list and 0 < len(grants) <= 1024)
    previous = end = 0
    for item in grants:
        key, first, count = fields(item, 3)
        require(number(key) in table and number(count) > 0)
        number(first)
        require(key > previous or (key == previous and first >= end))
        previous, end = key, first + count
        require(end <= table[key].count)
    predicate = None
    if cbor2.dumps(s[4]) != b"\x81\x01":
        tag, predicate = fields(s[4], 2)
        require(number(tag) == 2 and type(predicate) is str)
        require(0 < len(predicate.encode()) <= 4096)
    return Scope(
        head.instance,
        head.epoch,
        tuple(tuple(g) for g in grants),
        predicate,
        label(s[5]),
        octets(s[6]),
        Pin.parse(s[7]),
        label(s[8]),
    )


def _signature(
    signatures: dict[int, tuple[SignatureResult, ...]], position: int, key: bytes
) -> tuple[str, bool]:
    results = signatures.get(position, ())
    for result in results:
        if result.algorithm == 2 and result.key_id == key:
            if result.outcome.status == "valid":
                return "verified", result.authenticated
            if result.outcome.reason == "key_not_held":
                return "unavailable", False
    return "invalid", False


def _unpack(
    body: bytes,
    delivery: Delivery,
    admit: Admission,
    limits: Limits,
    usage: Usage,
    budget: WorkBudget,
) -> tuple[bytes, ContentCapacity] | None:
    """Open one recipient-sealed pack under the same P7 credits as its member."""
    if octets(delivery.audience) != admit.scope.audience:
        return None
    sealing = SealingInput(
        recipient_keys=(delivery.recipient,) if delivery.recipient else ()
    )
    outer = read_content(
        body, limits.read, sealing_input=sealing, registry_version=3, budget=budget
    )
    if (
        not isinstance(outer, ContentRead)
        or outer.wire.item_limit_offset is not None
        or "exceeds_capacity" in outer.opaque_reasons.values()
        or any(f.code == "exceeds_capacity" for f in outer.findings)
    ):
        raise OverflowError("private delivery read")
    require(len(outer.wire.segments) == 1)
    segment = outer.wire.segments[0]
    require(
        segment.end_offset == len(body)
        and not segment.framing_failure
        and not segment.closing
    )
    require(not segment.resync_refusals and len(segment.items) == 5)
    require([f.frame_type for f in segment.frames] == [17, 18, 18, 14])
    require(outer.last_commits.get(0) == 4)
    require(
        all(
            f.link.state == "linked"
            and not f.detached
            and f.payload.state == "verified"
            for f in segment.frames
        )
    )
    if outer.opaque_reasons.get((0, 2)) == "missing_key":
        require(all(f.code == "segment_key_not_held" for f in outer.findings))
        return None
    require(not outer.opaque_reasons and not outer.findings)
    if outer.fold is None or len(outer.fold.blob_declarations) != 1:
        raise InvalidState("expected one sealed carrier")
    blob = outer.fold.blob_declarations[0]
    require(
        blob.location.position == 2
        and blob.location.member == 0
        and blob.state == "complete"
    )
    require(
        blob.name == (1, delivery.member.digest) and blob.length == delivery.member.size
    )
    usage.debit(limits, "references", 1)
    usage.debit(limits, "decoded_bytes", blob.length)
    usage.debit(limits, "input_bytes", blob.length)
    member = blob.bytes()
    if member is None:
        raise InvalidState("incomplete sealed member")
    remaining = replace(
        limits.read,
        decoded_bytes_per_read=limits.read.decoded_bytes_per_read
        - outer.wire.payload_budget.decoded_total,
        items_per_read=limits.read.items_per_read - len(segment.items),
    )
    return member, remaining


def verify_observations(
    body: bytes,
    admit: Admission,
    *,
    limits: Limits,
    held: tuple[HeldKey, ...],
    trusted: tuple[bytes, ...],
    grants: tuple[Grant, ...],
    at: datetime,
    usage: Usage | None = None,
    current: Head | None = None,
    time_evidence: TimeEvidence | None = None,
    delivery: Delivery | None = None,
    opaque: frozenset[Pin] = frozenset(),
    unavailable: frozenset[Pin] = frozenset(),
) -> tuple[Judgment, ...]:
    """Check an optional P8 wrapper, release and ordered observation segment.

    Supply a whole-read capacity, independent admission, and a timezone-aware
    evaluation instant. Delivery admission must independently bind the recipient
    to the audience and pin the entire member, including any P11 suffix.
    InvalidState rejects malformed or uncommitted inputs. UnsupportedState
    rejects dependencies outside this view. A capacity stop raises OverflowError
    before any judgments are delivered.
    """
    require(at.utcoffset() is not None and limits.read.access == Access.WHOLE)
    size = len(body) + (len(time_evidence.suffix) if time_evidence else 0)
    usage = Usage() if usage is None else usage
    require(usage == Usage() and isinstance(body, bytes))
    usage.debit(limits, "input_bytes", size)
    usage.debit(limits, "references", len(grants) + len(admit.required))
    require(len(admit.required) <= 1024)
    read_limits = limits.read
    budget = WorkBudget(read_limits.labelling_units, read_limits.cryptographic_units)
    if delivery is not None:
        opened = _unpack(body, delivery, admit, limits, usage, budget)
        if opened is None:
            return (
                Judgment(
                    "opaque",
                    "opaque",
                    "opaque",
                    "opaque",
                    "opaque",
                    None,
                    at,
                    None,
                    "unknown",
                    "opaque",
                    (delivery.member,),
                    False,
                    None,
                    None,
                    None,
                ),
            )
        body, read_limits = opened
        if time_evidence is not None:
            suffix = time_evidence.suffix
            require(bool(suffix) and body.endswith(suffix))
            body = body[: -len(suffix)]
    read = read_content(
        body,
        read_limits,
        held_keys=held,
        trusted_keys=trusted,
        registry_version=3,
        budget=budget,
    )
    if not isinstance(read, ContentRead) or read.wire.item_limit_offset is not None:
        raise OverflowError("whole read stopped")
    if "exceeds_capacity" in read.opaque_reasons.values() or any(
        f.code == "exceeds_capacity" for f in read.findings
    ):
        raise OverflowError("observation read capacity")
    require(len(read.wire.segments) == 2 and read.wire.depth_refusal is None)
    require(not read.opaque_reasons)
    release, carrier = read.wire.segments
    require(carrier.end_offset == len(body))
    for i, segment in enumerate((release, carrier)):
        require(segment.framing_failure is None and segment.frames)
        require(segment.frames[-1].frame_type == 14)
        require(read.last_commits.get(i) == segment.frames[-1].position)
        require(not segment.closing and not segment.resync_refusals)
        for f in segment.frames:
            require(isinstance(f.envelope, Frame))
            require(f.link.state in ("linked", "healed") and not f.detached)
            require(f.payload.state == "verified")
            require(f.frame_type in ((1, 6, 9, 14) if i == 0 else (9, 14)))
    require(release.frames[-1].link.effective_identifier == admit.release)
    if len(carrier.frames) < 2 or read.fold is None:
        raise InvalidState("missing manifest")
    assets, policy_bound = _release(read, admit, usage, limits)
    blobs = {
        b.location.position: b
        for b in read.fold.visible_dataset.blob_declarations
        if b.location.segment == 1 and b.state == "complete"
    }
    images = dict(assets)
    statements: list[tuple[int, bytes]] = []
    found = False
    for frame in carrier.frames[:-1]:
        require(frame.position in blobs)
        blob = blobs[frame.position]
        usage.debit(limits, "decoded_bytes", blob.length)
        raw = blob.bytes()
        if raw is None:
            raise InvalidState("missing carrier payload")
        pin = Pin(blob.name[1], len(raw))
        if found:
            usage.debit(limits, "statements", 1)
            if len(statements) >= 1024:
                raise OverflowError("statements", len(statements) + 1)
            statements.append((frame.position, raw))
        elif pin == admit.head.manifest:
            head, table = _check_image(admit, raw, assets, images, limits, usage)
            found = True
        else:
            images[pin] = raw
    if not found:
        raise InvalidState("missing admitted manifest")
    image = "verified" if head == admit.head else "invalid"
    freshness = head.compare(current)
    bound = _time(body, time_evidence, at)
    signatures = dict(read.authentication[1].signatures)
    answers = []
    for position, raw in statements or [(0, b"")]:
        signature = authority = scope = outcome = "absent"
        claimed = signer = role = None
        pins = admit.required
        if position:
            s = record(raw)
            require(len(s) >= 2 and s[0] == "gts2 validation")
            revision = number(s[1])
            if revision == 1:
                fields(s, 14)
                s[5:5] = ["legacy", bytes(32)]
            elif revision != 2:
                raise UnsupportedState("statement revision")
            fields(s, 16)
            require(Pin.parse(s[2]) == head.manifest)
            request = _scope(s, head, table)
            signer, role = octets(s[10]), label(s[11])
            signature, authenticated = _signature(signatures, position, signer)
            scope = "verified" if request == admit.scope and policy_bound else "invalid"
            usage.debit(limits, "references", len(grants) + len(request.fields))
            authorized = any(
                g.key_id == signer
                and g.role == role
                and g.scope == request
                and g.valid_from <= at < g.valid_until
                for g in grants
            )
            authority = "verified" if authenticated and authorized else "untrusted"
            if signature != "verified":
                authority = signature
            if revision == 1:
                authority = scope = "unsupported"
            outcome = label(s[9])
            require(outcome in ("pass", "fail", "indeterminate"))
            tag, seconds, nanos = fields(s[12], 3)
            require(number(tag) == 4 and type(seconds) is int)
            require(-62135596800 <= seconds <= 253402300799)
            claimed = (seconds, number(nanos, 999999999))
            require(type(s[13]) is list and len(s[13]) <= 1024)
            usage.debit(limits, "references", len(s[13]))
            encoded = [cbor2.dumps(p) for p in s[13]]
            require(encoded == sorted(set(encoded)))
            pins = tuple(Pin.parse(p) for p in s[13])
            if pins != admit.required:
                scope = "invalid"
            if cbor2.dumps(s[14:]) != cbor2.dumps([[1], [1]]):
                raise UnsupportedState("execution or transition evidence")
        needed = set(pins) | set(admit.required) | {admit.scope.policy}
        missing = tuple(
            sorted(
                (
                    p
                    for p in needed
                    if p not in images
                    or p in opaque
                    or p in unavailable
                    or (p == admit.scope.policy and not policy_bound)
                ),
                key=lambda p: (p.digest, p.size),
            )
        )
        completeness = (
            "opaque"
            if opaque.intersection(missing)
            else "unavailable"
            if unavailable.intersection(missing)
            else "incomplete"
            if missing
            else "verified"
        )
        accepted = (
            outcome == "pass"
            and image == signature == scope == authority == completeness == "verified"
            and (not admit.require_current or freshness == "current")
            and (not admit.require_time or bound is not None)
        )
        answers.append(
            Judgment(
                image,
                scope,
                signature,
                authority,
                outcome,
                claimed,
                at,
                bound,
                freshness,
                completeness,
                missing,
                accepted,
                signer,
                role,
                Pin(blobs[position].name[1], len(raw)) if position else None,
            )
        )
    return tuple(answers)
