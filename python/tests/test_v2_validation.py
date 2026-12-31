# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Signed observation and release admission across the P12 carrier boundary."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha512

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from gts.v2.content import ContentCapacity
from gts.v2.frame import decode_frame, encode_plain_frame
from gts.v2.header import decode_header
from gts.v2.range import RangeAccumulator
from gts.v2.signatures import HeldKey, key_identifier, signature_message
from gts.v2.state_image import InvalidState, Pin
from gts.v2.validation import Admission, Grant, Head, Limits, Scope, verify_observations


def pin(value, size):
    return Pin(bytes.fromhex(value), size)


HEAD = Head(
    bytes([17]) * 32,
    0,
    0,
    pin("5c4dc3ad272fddddb2a1ee5b7efc62784ad5e3154478b5398af113061f14933a", 249),
)
SCOPE = Scope(
    HEAD.instance,
    0,
    ((2, 7, 1),),
    None,
    "accept cargo",
    b"C" * 32,
    pin("7a54691e8d78d15f893bd0ba462bdf5e2529a78b3ea3d5b02b1094804318f263", 20),
    "1",
)
ADMIT = Admission(
    bytes.fromhex("18f9bc021991988bc5db94782041f378a45897c5d341ac5541d1b21fa6e2fcc6"),
    pin("b2bb439761522f8e2e033179d3472b3739782c48df643a8b744dcfc85ee657df", 180),
    pin("bca167653b21996ed89fc0516ff0cfac10471b51da13ac86678e22e74f1cbfcb", 99),
    pin("4560934c8d5ef17caa3bac3c8f3f05d8fcd3cf7a8a1cc2c3e386ecc638ca1abc", 20),
    pin("d81d6dd27f528e5529bd31351f843c29cb2887733b14559e859d147d461f2b18", 132),
    HEAD,
    SCOPE,
    "urn:x:d",
)
AT = datetime.fromtimestamp(100, UTC)
LIMITS = Limits(65536, 64, 2, ContentCapacity())


def grant(key):
    return Grant(key.key_id, "validator", SCOPE, AT, AT + timedelta(seconds=1))


@pytest.fixture
def carrier(pytestconfig):
    root = pytestconfig.rootpath.parent / "vectors/v2/P12"
    key = (root / "validator.bin").read_bytes()
    signer = HeldKey(key_identifier(2, key), 2, key)
    return (root / "validation.gts").read_bytes(), dict(
        grants=(grant(signer),),
        held=(signer,),
        trusted=(signer.key_id,),
        at=AT,
        limits=LIMITS,
        current=replace(HEAD, generation=1, manifest=Pin.of(b"new")),
    )


def test_historical_observation(carrier):
    data, options = carrier
    (result,) = verify_observations(data, ADMIT, **options)
    assert result.accepted and result.outcome == "pass"
    assert (
        result.image
        == result.authority
        == result.signature
        == result.scope
        == "verified"
    )
    assert result.freshness == "stale" and result.independent_time is None
    assert result.claimed_time == (0, 0) and result.verified_at == AT
    for requirement in ("require_current", "require_time"):
        request = replace(ADMIT, **{requirement: True})
        assert not verify_observations(data, request, **options)[0].accepted
    for change in (
        dict(purpose="release cargo"),
        dict(audience=b"D" * 32),
        dict(fields=((2, 8, 1),)),
        dict(policy=Pin.of(b"other")),
    ):
        scope = replace(SCOPE, **change)
        (row,) = verify_observations(data, replace(ADMIT, scope=scope), **options)
        assert (
            row.signature == "verified" and row.scope == "invalid" and not row.accepted
        )


def test_role_time_and_evidence(carrier):
    data, options = carrier
    for change in (
        dict(grants=()),
        dict(trusted=()),
        dict(at=AT + timedelta(seconds=1)),
    ):
        (row,) = verify_observations(data, ADMIT, **(options | change))
        assert row.signature == "verified" and row.authority == "untrusted"
        assert not row.accepted
    for reason in ("opaque", "unavailable"):
        (row,) = verify_observations(
            data, ADMIT, **options, **{reason: frozenset([SCOPE.policy])}
        )
        assert row.completeness == reason and row.missing == (SCOPE.policy,)
        assert not row.accepted


def test_release_substitutions_and_limits(carrier):
    data, options = carrier
    for change in (
        dict(schema=ADMIT.layout),
        dict(image=Pin.of(b"altered")),
        dict(release=bytes(32)),
    ):
        with pytest.raises(InvalidState):
            verify_observations(data, replace(ADMIT, **change), **options)
    epoch = replace(HEAD, epoch=1)
    (row,) = verify_observations(data, replace(ADMIT, head=epoch), **options)
    assert row.image == "invalid" and not row.accepted
    for limit in (
        dict(input_bytes=len(data) - 1),
        dict(statements=0),
        dict(field_elements=63),
    ):
        options["limits"] = replace(LIMITS, **limit)
        with pytest.raises(OverflowError):
            verify_observations(data, ADMIT, **options)


def rebuild(data, mode):
    """Keep the release and manifest, rebuild the carrier and commit."""
    start = decode_header(data).next_offset
    while True:
        frame = decode_frame(data, start)
        start = frame.next_offset
        if frame.frame_type == 14:
            break
    opener = decode_header(data, start)
    manifest = decode_frame(data, opener.next_offset)
    original = decode_frame(data, manifest.next_offset)
    prefix = data[: manifest.next_offset]
    acc = RangeAccumulator(opener.identifier)
    acc.append(manifest.identifier)
    head = manifest.identifier
    other = None
    if mode != "unsigned":
        value = cbor2.loads(original.stored_payload)
        if mode == "conflict":
            prefix = data[: original.next_offset]
            head = original.identifier
            acc.append(head)
            value[9] = "fail"
        if mode == "external":
            pin = Pin.of(b"external evidence")
            value[13] = [[[1, pin.digest], pin.size]]
        if mode == "mutation":
            value[5] = "release cargo"
        if mode == "legacy":
            value[1] = 1
            del value[5:7]
        if mode != "mutation":
            ml = MLDSA65PrivateKey.generate()
            ed = Ed25519PrivateKey.generate()
            key = (
                ml.public_key().public_bytes_raw() + ed.public_key().public_bytes_raw()
            )
            other = HeldKey(key_identifier(2, key), 2, key)
            value[8 if mode == "legacy" else 10] = other.key_id
        body = cbor2.dumps(value)
        wire = encode_plain_frame(head, 9, [Pin.of(body).digest, [1]], body)
        head = decode_frame(wire).identifier
        acc.append(head)
        if other:
            subject = signature_message(2, other.key_id, opener.identifier, head)
            context = b"COMPSIG-MLDSA65-Ed25519-SHA512"
            message = (
                b"CompositeAlgorithmSignatures2025"
                + context
                + b"\0"
                + sha512(subject).digest()
            )
            signatures = [
                [2, other.key_id, ml.sign(message, context) + ed.sign(message)]
            ]
        else:
            signatures = cbor2.loads(data[manifest.next_offset :])[-1]
        prefix += wire[:-1] + cbor2.dumps(signatures)
    root = acc.root()
    return prefix + encode_plain_frame(
        head, 14, [root.count - 1, root.digest], b""
    ), other


@pytest.mark.parametrize("mode", ["unsigned", "mutation", "legacy", "conflict"])
def test_carrier_changes(carrier, mode):
    data, options = carrier
    rebuilt, key = rebuild(data, mode)
    if key:
        options["held"] += (key,)
        options["trusted"] += (key.key_id,)
        options["grants"] += (grant(key),)
    rows = verify_observations(rebuilt, ADMIT, **options)
    if mode == "conflict":
        assert [r.outcome for r in rows] == ["pass", "fail"]
        assert [r.signature for r in rows] == ["verified", "verified"]
        assert rows[0].accepted and not rows[1].accepted
        return
    (row,) = rows
    assert not row.accepted and row.image == "verified"
    if mode == "legacy":
        assert (
            row.signature == "verified" and row.scope == row.authority == "unsupported"
        )
    else:
        assert row.signature == ("invalid" if mode == "mutation" else "absent")


def test_recipient_delivery(carrier, pytestconfig):
    from gts.v2.sealed import RecipientKey
    from gts.v2.validation import Delivery, Usage

    data, options = carrier
    packed = (
        pytestconfig.rootpath.parent / "vectors/v2/P12/validation-private.gts"
    ).read_bytes()
    recipient = RecipientKey(
        1,
        bytes.fromhex(
            "facb6f17abd9fb679882d4e4e41256c4b3cd424a8da8e5d23dde398d9db33444"
        ),
        b"\x23" * 32,
    )
    delivery = Delivery(SCOPE.audience, Pin.of(data), recipient)
    usage = Usage()
    result = verify_observations(
        packed, ADMIT, delivery=delivery, usage=usage, **options
    )
    assert result == verify_observations(data, ADMIT, **options)
    assert result[0].accepted
    assert usage.input_bytes == len(data) + len(packed)
    for witness, freshness in (
        (HEAD, "current"),
        (options["current"], "stale"),
        (None, "unknown"),
    ):
        (private,) = verify_observations(
            packed,
            replace(ADMIT, require_current=True),
            delivery=delivery,
            **(options | {"current": witness}),
        )
        assert private.freshness == freshness
        assert private.accepted == (freshness == "current")
        assert private.signature == private.authority == "verified"
        assert private.independent_time is None
    for blocked in (
        replace(delivery, recipient=None),
        replace(delivery, audience=b"D" * 32),
    ):
        (row,) = verify_observations(packed, ADMIT, delivery=blocked, **options)
        assert row.completeness == row.signature == "opaque" and not row.accepted
        assert row.signer is row.statement is None
    with pytest.raises(InvalidState):
        verify_observations(
            packed, ADMIT, delivery=replace(delivery, member=Pin.of(packed)), **options
        )
    for small in (
        replace(LIMITS, input_bytes=usage.input_bytes - 1),
        replace(LIMITS, read=replace(LIMITS.read, items_per_read=13)),
        replace(LIMITS, read=replace(LIMITS.read, decoded_bytes_per_read=14000)),
    ):
        with pytest.raises(OverflowError):
            verify_observations(
                packed, ADMIT, delivery=delivery, **(options | dict(limits=small))
            )


def test_timestamped_observation(carrier, pytestconfig, tmp_path):
    from gts.v2.certification import (
        Authority,
        CertificationLimits,
        CertificationTrust,
        OpenSSLVerification,
    )
    from gts.v2.validation import TimeEvidence

    data, options = carrier
    root = pytestconfig.rootpath.parent / "vectors/v2/P12"

    def authority(name):
        return Authority(
            (root / f"validation-{name}.der").read_bytes(),
            (root / "validation-root.der").read_bytes(),
            first_sequence=1,
            last_sequence=1,
        )

    trust = CertificationTrust(
        b"A" * 32,
        "validation",
        2,
        (authority("ml"),),
        (authority("slh"),),
        (authority("tsa"),),
        frozenset(["1.3.6.1.4.1.32473.1"]),
        infrastructure_algorithms=frozenset(
            [
                "1.2.840.113549.1.1.1",
                "1.2.840.113549.1.1.13",
                "2.16.840.1.101.3.4.2.3",
                "2.16.840.1.101.3.4.2.1",
            ]
        ),
    )
    evidence = TimeEvidence(
        (root / "validation-time.bin").read_bytes(),
        trust,
        OpenSSLVerification(tmp_path),
        CertificationLimits(),
    )
    at = datetime(2027, 1, 1, tzinfo=UTC)
    options.update(
        at=at,
        grants=(replace(options["grants"][0], valid_until=at + timedelta(seconds=1)),),
        time_evidence=evidence,
    )
    admit = replace(ADMIT, require_time=True)
    (row,) = verify_observations(data, admit, **options)
    assert row.accepted and row.freshness == "stale"
    assert row.claimed_time == (0, 0) and row.verified_at == at
    assert row.independent_time.second == datetime(2026, 12, 12, 19, 5, 23, tzinfo=UTC)
    with pytest.raises(InvalidState):
        verify_observations(rebuild(data, "unsigned")[0], admit, **options)


def test_unavailable_external_evidence(carrier):
    data, options = carrier
    data, key = rebuild(data, "external")
    evidence = Pin.of(b"external evidence")
    admit = replace(ADMIT, required=(evidence,))
    options.update(held=(key,), trusted=(key.key_id,), grants=(grant(key),))
    for reason in ("incomplete", "opaque", "unavailable"):
        view = {} if reason == "incomplete" else {reason: frozenset([evidence])}
        (row,) = verify_observations(data, admit, **options, **view)
        assert row.signature == row.authority == row.scope == "verified"
        assert row.completeness == reason and row.missing == (evidence,)
        assert not row.accepted
