# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Read and append exact-byte certification chains (P11)."""

from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha3_512, sha512
from io import BytesIO
from typing import BinaryIO, Literal

from ._certification_cms import (
    Authority,
    CertificationRevoked,
    CertificationTime,
    CertificationTrust,
    OpenSSLVerification,
)
from ._certification_wire import (
    FRAME_TYPE,
    HEADER,
    MAX_CRLS,
    MAX_PAYLOAD,
    ArchiveHead,
    CertificationError,
    CertificationRefusal,
    CertificationUntrusted,
    Evidence,
    Policy,
    Statement,
    carrier,
    evidence,
    head,
    parse_statement,
)
from ._decode import WireError
from .frame import decode_frame
from .framing import NESTING_LIMIT, ItemFramingError, _head, item_end
from .header import decode_header
from .resync import decode_resync


@dataclass(frozen=True)
class CertificationLimits:
    scan_bytes: int = 1 << 30
    item_bytes: int = 1 << 26
    items: int = 1 << 20
    links: int = 1024
    crypto_operations: int = 4096
    evidence_bytes: int = MAX_PAYLOAD
    crls: int = MAX_CRLS

    def __post_init__(self) -> None:
        if any(type(v) is not int or v < 0 for v in vars(self).values()):
            raise ValueError("certification limits must be nonnegative integers")


_DEFAULT_LIMITS = CertificationLimits()


@dataclass(frozen=True)
class CertificationResult:
    status: Literal[
        "certified",
        "uncertified_suffix",
        "absent",
        "invalid",
        "untrusted",
        "torn",
        "refused",
        "checkpoint_mismatch",
    ]
    head: ArchiveHead | None
    hashes: tuple[bool, ...]
    signers: tuple[bool | None, ...]
    time: CertificationTime | None
    reason: str | None = None
    checkpoint_relation: Literal["not_supplied", "exact", "ancestor", "unseen"] = (
        "not_supplied"
    )
    authority_fingerprints: tuple[bytes, ...] = ()
    infrastructure_algorithms: tuple[tuple[str, str], ...] = ()


@dataclass
class _Usage:
    limits: CertificationLimits
    items: int = 0
    links: int = 0
    crls: int = 0
    work: int = 0

    def claim_items(self, count: int) -> None:
        if self.items + count > self.limits.items:
            raise CertificationRefusal("input item count limit")
        self.items += count

    def claim_link(self) -> None:
        if self.links >= self.limits.links:
            raise CertificationRefusal("certification count limit")
        self.links += 1

    def claim_crls(self, count: int) -> None:
        if count > min(MAX_CRLS, self.limits.crls - self.crls):
            raise CertificationRefusal("too many CRLs")
        self.crls += count

    def claim_crypto(self, policy: Policy, crls: int, renewal: bool) -> None:
        parties = 3 if policy == 2 else 1
        self.work += parties * (4 + crls) + (3 * (1 + crls) if renewal else 0)
        if self.work > self.limits.crypto_operations:
            raise CertificationRefusal("cryptographic work limit")


_FRAME_PREFIX = bytes([0x8B, 2, FRAME_TYPE])
_EMPTY_CONTENT = _FRAME_PREFIX + b"\xf4\xf4\x80"


def _item_bound(pending: bytearray, pos: int, limits: CertificationLimits) -> int:
    if not pending.startswith(_FRAME_PREFIX, pos):
        # A recognizable type-20 record with a malformed envelope cannot be
        # skipped as ordinary material before a subsequent archival link.
        if len(pending) > pos and pending[pos] >> 5 == 4:
            view = memoryview(pending)
            try:
                _, count, start = _head(view, pos, pos)
                if count is None or count >= 2:
                    major, kind, start = _head(view, start, pos)
                    if (major, kind) == (0, 2):
                        major, frame_type, _ = _head(view, start, pos)
                        if (major, frame_type) == (0, FRAME_TYPE):
                            raise CertificationError("noncanonical certification frame")
            except ItemFramingError as error:
                if error.reason != "torn_tail":
                    raise
        return limits.item_bytes
    maximum = min(limits.evidence_bytes, MAX_PAYLOAD)
    if len(pending) - pos > len(_EMPTY_CONTENT):
        if not pending.startswith(_EMPTY_CONTENT, pos):
            raise CertificationError("invalid certification envelope")
        try:
            major, size, _ = _head(memoryview(pending), pos + len(_EMPTY_CONTENT), pos)
        except ItemFramingError as error:
            if error.reason != "torn_tail":
                raise
        else:
            if major != 0 or size is None:
                raise CertificationError("invalid declared certification length")
            if size > maximum:
                raise CertificationRefusal("certification evidence size limit")
    return min(limits.item_bytes, maximum + 128)


def _check_opener(raw: bytes) -> None:
    if raw.startswith(b"\x87\x01"):
        decode_header(raw)
    elif raw.startswith(b"\x8b\x05"):
        opener = decode_resync(raw)
        if (
            opener.identifier is not None
            and opener.identifier != opener.stored_identifier
        ):
            raise CertificationError("resync identifier mismatch")
    else:
        raise CertificationError("expected a generation 2 segment opener")


class _Input:
    def __init__(self, stream: BinaryIO, usage: _Usage):
        self.stream = stream
        self.usage = usage
        self.limits = usage.limits
        self.read = 0

    def items(self) -> Iterator[bytes]:
        pending = bytearray()
        eof = False
        while not eof or pending:
            pos = 0
            while pos < len(pending):
                try:
                    bound = _item_bound(pending, pos, self.limits)
                    end = item_end(memoryview(pending), pos, NESTING_LIMIT)
                except ItemFramingError as error:
                    if error.reason != "torn_tail" or eof:
                        raise
                    break
                if end - pos > bound:
                    raise CertificationRefusal("input item byte limit")
                self.usage.claim_items(1)
                yield bytes(pending[pos:end])
                pos = end
            del pending[:pos]
            if eof:
                break
            # Double the incomplete prefix before retrying its structural scan.
            # Short reads never trigger repeated scans of the same large item.
            bound = _item_bound(pending, 0, self.limits)
            room = bound - len(pending)
            # Bytes following an ordinary item may start a new evidence frame.
            # Cap speculative read-ahead by that frame's allocation budget.
            read_ahead = min(65536, self.limits.evidence_bytes + 128)
            want = min(
                max(read_ahead, len(pending)),
                max(1, room),
                max(1, self.limits.scan_bytes - self.read),
            )
            while want:
                block = self.stream.read(want)
                if block is None:
                    raise CertificationRefusal("input stream unavailable")
                if not block:
                    eof = True
                    break
                self.read += len(block)
                if self.read > self.limits.scan_bytes or len(block) > want:
                    raise CertificationRefusal("input byte limit")
                if len(pending) + len(block) > bound:
                    raise CertificationRefusal("input item byte limit")
                pending.extend(block)
                want -= len(block)


def _admit_evidence(
    usage: _Usage, trust: CertificationTrust, carried: tuple[bytes, ...], renewal: bool
) -> None:
    if trust.policy == 1:
        if carried:
            raise CertificationError("policy 1 requires external CRLs")
        crls = trust.aligned_crls
        usage.claim_crls(len(crls))
        if sum(map(len, crls)) > min(MAX_PAYLOAD, usage.limits.evidence_bytes):
            raise CertificationRefusal("external CRL evidence size limit")
    else:
        crls = carried
    usage.claim_crypto(trust.policy, len(crls), renewal)


def _verify_authorities(
    ev: Evidence,
    s: Statement,
    trust: CertificationTrust,
    provider: OpenSSLVerification,
    now: datetime,
    prior_time: CertificationTime | None,
    prior_authorities: tuple[bytes, ...],
    checks: list[bool | None],
) -> tuple[CertificationTime | None, tuple[bytes, ...], set[tuple[str, str]]]:
    algorithms: set[tuple[str, str]] = set()
    pins = s.signers
    stamp = None
    if s.policy == 2:
        stamp, tsa, observed = provider.timestamp(ev, trust, now, s.sequence)
        algorithms.update(observed)
        pins = (*pins, tsa)
        if prior_time is not None and stamp < prior_time:
            raise CertificationError("renewal timestamp predates its predecessor")
    when = stamp or CertificationTime.from_datetime(now)
    errors = []
    for i, signature in enumerate(ev.signatures):
        try:
            algorithms.update(
                provider.signer(signature, i + 1, s, ev.statement, trust, ev.crls, when)
            )
            checks[i] = True
        except CertificationUntrusted as error:
            errors.append(str(error))
        except CertificationError as error:
            checks[i] = False
            errors.append(str(error))
    if errors:
        error_type = CertificationError if False in checks else CertificationUntrusted
        raise error_type(" | ".join(errors))
    if prior_time is not None:
        algorithms.update(
            provider.predecessor(trust, prior_authorities, prior_time, ev.crls, when)
        )
    return stamp, pins, algorithms


def _scan(
    stream: BinaryIO,
    trust: CertificationTrust,
    provider: OpenSSLVerification,
    usage: _Usage,
    checkpoint: ArchiveHead | None,
    now: datetime,
) -> tuple[CertificationResult, int, tuple[bytes, bytes]]:
    sha2, sha3 = sha512(), sha3_512()
    verified = None
    offset = 0
    hashes: tuple[bool, ...] = ()
    signers: tuple[bool | None, ...] = ()
    trusted_time = None
    authorities: tuple[bytes, ...] = ()
    algorithms: set[tuple[str, str]] = set()
    checkpoint_seen = False
    before_header: tuple[bytes, bytes] | None = None
    opened_at = 0
    expect_opener = False
    reader = iter(_Input(stream, usage).items())

    def result(status, reason=None):
        relation: Literal["not_supplied", "exact", "ancestor", "unseen"]
        if checkpoint is None:
            relation = "not_supplied"
        elif checkpoint == verified:
            relation = "exact"
        elif checkpoint_seen:
            relation = "ancestor"
        else:
            relation = "unseen"
        return (
            CertificationResult(
                status,
                verified,
                hashes,
                signers,
                trusted_time,
                reason,
                relation,
                authorities,
                tuple(sorted(algorithms)),
            ),
            offset,
            (sha2.digest(), sha3.digest()),
        )

    def absorb(raw: bytes) -> None:
        nonlocal offset
        sha2.update(raw)
        sha3.update(raw)
        offset += len(raw)

    try:
        for raw in reader:
            if not offset or expect_opener:
                _check_opener(raw)
                expect_opener = False
            if raw == HEADER:
                before_header = (sha2.copy().digest(), sha3.copy().digest())
                opened_at = offset
                absorb(raw)
                continue
            if not raw.startswith(_FRAME_PREFIX):
                before_header = None
                absorb(raw)
                continue
            if before_header is None or not opened_at:
                raise CertificationError("certification outside dedicated segment")
            usage.claim_link()
            frame = decode_frame(raw, registry_version=3)
            payload = bytes(frame.stored_payload)
            expected_frame, expected_commit = carrier(payload)
            if raw != expected_frame:
                raise CertificationError("invalid certification envelope")
            try:
                commit = next(reader)
            except StopIteration:
                return result("torn", "missing certification commit")
            if commit != expected_commit:
                raise CertificationError("wrong certification commit")
            ev = evidence(payload, max_crls=usage.limits.crls - usage.crls)
            usage.claim_crls(len(ev.crls))
            s = parse_statement(ev.statement)
            if len(ev.signatures) != s.policy or (ev.timestamp is not None) != (
                s.policy == 2
            ):
                raise CertificationError("evidence disagrees with suite")
            if s.policy == 1 and ev.crls:
                raise CertificationError("policy 1 requires external CRLs")
            if (s.archive, s.purpose, s.policy) == (
                trust.archive,
                trust.purpose,
                trust.policy,
            ):
                hashes = tuple(
                    a == b
                    for a, b in zip(s.hashes, before_header[: s.policy], strict=True)
                )
                checks: list[bool | None] = [None] * s.policy
                signers = tuple(checks)
                if s.length != opened_at or not all(hashes):
                    raise CertificationError("certified prefix mismatch")
                if s.policy == 2 and s.previous != verified:
                    raise CertificationError(
                        "certification does not extend the verified head"
                    )
                _admit_evidence(
                    usage, trust, ev.crls, verified is not None and s.policy == 2
                )
                try:
                    stamp, pins, observed = _verify_authorities(
                        ev, s, trust, provider, now, trusted_time, authorities, checks
                    )
                finally:
                    signers = tuple(checks)
                verified = head(s.sequence, opened_at, raw, commit)
                if s.policy == 2 and verified == checkpoint:
                    checkpoint_seen = True
                trusted_time = stamp
                authorities = pins
                if s.policy == 1:
                    algorithms.clear()
                algorithms.update(observed)
            absorb(raw)
            absorb(commit)
            before_header = None
            expect_opener = True
        if checkpoint is not None and checkpoint != verified and not checkpoint_seen:
            return result("checkpoint_mismatch")
        if verified is None:
            return result("absent")
        return result(
            "certified"
            if offset == verified.offset + verified.length
            else "uncertified_suffix"
        )
    except ItemFramingError as error:
        if error.reason == "nesting_depth":
            return result("refused", str(error))
        return result("torn" if error.reason == "torn_tail" else "invalid", str(error))
    except (CertificationRefusal, OSError) as error:
        return result("refused", str(error))
    except CertificationRevoked as error:
        verified, trusted_time, authorities = None, None, ()
        algorithms.clear()
        checkpoint_seen = False
        return result("untrusted", str(error))
    except CertificationUntrusted as error:
        return result("untrusted", str(error))
    except (
        WireError,
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        OverflowError,
    ) as error:
        return result("invalid", str(error))


def verify_certifications(
    source: BinaryIO | bytes,
    trust: CertificationTrust,
    provider: OpenSSLVerification,
    *,
    limits: CertificationLimits = _DEFAULT_LIMITS,
    checkpoint: ArchiveHead | None = None,
    verification_time: datetime | None = None,
) -> CertificationResult:
    """Verify exact item boundaries in one pass over a whole object or a stream."""
    now = verification_time or datetime.now(UTC)
    if now.utcoffset() is None:
        raise ValueError("verification time must include a time zone")
    stream = BytesIO(source) if isinstance(source, bytes) else source
    return _scan(stream, trust, provider, _Usage(limits), checkpoint, now)[0]


@dataclass(frozen=True)
class CertificationSigner:
    authority: Authority
    sign_cms: Callable[[bytes], bytes]


def append_certification(
    source: BinaryIO | bytes,
    trust: CertificationTrust,
    provider: OpenSSLVerification,
    signers: Sequence[CertificationSigner],
    *,
    crls: tuple[bytes, ...] = (),
    timestamp: Callable[[bytes], bytes] | None = None,
    checkpoint: ArchiveHead | None = None,
    limits: CertificationLimits = _DEFAULT_LIMITS,
) -> bytes:
    """Return the complete verified segment to append at this immutable extent."""
    now = datetime.now(UTC)
    stream = BytesIO(source) if isinstance(source, bytes) else source
    usage = _Usage(limits)
    result, length, digests = _scan(stream, trust, provider, usage, checkpoint, now)
    if result.status == "refused":
        raise CertificationRefusal(result.reason)
    if result.status == "untrusted":
        raise CertificationUntrusted(result.reason)
    if not length or result.status not in ("absent", "certified", "uncertified_suffix"):
        raise CertificationError(result.reason or result.status)
    if len(signers) != trust.policy or (timestamp is not None) != (trust.policy == 2):
        raise CertificationError(
            "signing or timestamp configuration does not match suite"
        )
    usage.claim_items(3)
    usage.claim_link()
    usage.claim_crls(len(crls))
    _admit_evidence(usage, trust, crls, trust.policy == 2 and result.head is not None)
    maximum = min(MAX_PAYLOAD, limits.evidence_bytes)
    for signer, grants in zip(
        signers, (trust.ml_signers, trust.hash_signers)[: trust.policy], strict=True
    ):
        if signer.authority not in grants:
            raise CertificationUntrusted("signing certificate lacks role grant")
    parent = result.head if trust.policy == 2 else None
    s = Statement(
        trust.policy,
        trust.archive,
        trust.purpose,
        parent.sequence + 1 if parent else 1,
        parent,
        length,
        digests[: trust.policy],
        tuple(signer.authority.fingerprint for signer in signers),
    )
    subject = s.encode()
    size = len(subject) + sum(map(len, crls))
    minimum = size + 4627 + (29792 if trust.policy == 2 else 0)
    if minimum >= maximum:
        raise CertificationRefusal("certification evidence size limit")
    if (
        minimum >= limits.item_bytes
        or minimum + len(HEADER) + length >= limits.scan_bytes
    ):
        raise CertificationRefusal("insufficient space for the signed carrier")
    signed = []
    for signer in signers:
        signature = signer.sign_cms(subject)
        size += len(signature)
        if size > maximum:
            raise CertificationRefusal("certification evidence size limit")
        signed.append(signature)
    sigs = tuple(signed)
    ev = Evidence(subject, sigs, None, crls)
    if timestamp is not None:
        token = timestamp(ev.timestamp_subject())
        if size + len(token) > maximum:
            raise CertificationRefusal("certification evidence size limit")
        ev = Evidence(subject, sigs, token, crls)
    payload = ev.encode()
    if len(payload) > maximum:
        raise CertificationRefusal("certification evidence size limit")
    raw, commit = carrier(payload)
    if max(map(len, (HEADER, raw, commit))) > limits.item_bytes:
        raise CertificationRefusal("input item byte limit")
    if length + len(HEADER) + len(raw) + len(commit) > limits.scan_bytes:
        raise CertificationRefusal("input byte limit")
    # Check the writer's credentials and completed evidence before releasing bytes.
    _verify_authorities(
        ev,
        s,
        trust,
        provider,
        datetime.now(UTC),
        result.time,
        result.authority_fingerprints,
        [None] * trust.policy,
    )
    return HEADER + raw + commit
