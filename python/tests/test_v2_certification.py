# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

"""Exact coverage, authority, and continuity of the independent OpenSSL P11 corpus."""

import json
from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from io import BytesIO
from pathlib import Path

import cbor2
import pytest
from asn1crypto import cms, core
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519

from gts.v2 import Header, certification
from gts.v2._certification_cms import _status_at
from gts.v2._certification_wire import (
    HEADER,
    CertificationError,
    CertificationRefusal,
    carrier,
    evidence,
    parse_statement,
)
from gts.v2.certification import (
    ArchiveHead,
    Authority,
    CertificationLimits,
    CertificationSigner,
    CertificationTime,
    CertificationTrust,
    OpenSSLVerification,
    append_certification,
    verify_certifications,
)
from gts.v2.resync import encode_resync

CORPUS = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "P11"
MANIFEST = json.loads((CORPUS / "manifest.json").read_bytes())
NEGATIVE = json.loads((CORPUS / "negative.json").read_bytes())
OBSERVED = datetime(2027, 1, 1, tzinfo=UTC)


class AsOf(datetime):
    @classmethod
    def now(cls, tz=None):
        return OBSERVED


def grant(name):
    first, last = MANIFEST["grant_sequences"][name]
    return Authority(
        (CORPUS / (name + ".der")).read_bytes(),
        (CORPUS / "root.der").read_bytes(),
        first_sequence=first,
        last_sequence=last,
    )


def trust(policy=2):
    return CertificationTrust(
        bytes.fromhex(MANIFEST["archive"]),
        MANIFEST["purpose"],
        policy,
        (grant("ml-1"), grant("ml-2")),
        (grant("slh-1"), grant("slh-2")),
        (grant("tsa"),),
        frozenset({MANIFEST["timestamp_policy"]}),
        aligned_crls=tuple((CORPUS / n).read_bytes() for n in MANIFEST["aligned_crls"])
        if policy == 1
        else (),
        max_crl_age_seconds=MANIFEST["max_crl_age_seconds"],
        infrastructure_algorithms=frozenset(MANIFEST["infrastructure_algorithms"]),
    )


class ShortReads(BytesIO):
    def read(self, size=-1):
        assert size > 0
        return super().read(min(size, 17))


def read(data, policy, provider, **options):
    return verify_certifications(
        data, policy, provider, verification_time=OBSERVED, **options
    )


@pytest.mark.parametrize("case", NEGATIVE["cases"], ids=lambda c: c["name"])
def test_shared_negative_recipes(case, tmp_path):
    positive = {c["name"]: c for c in MANIFEST["cases"]}
    raw = bytearray((CORPUS / positive[case["source"]]["wire"]).read_bytes())
    if "replace_carrier" in case:
        raw[positive[case["source"]]["source_extent"] :] = (
            CORPUS / case["replace_carrier"]
        ).read_bytes()
    for offset, encoded in case.get("patches", []):
        patch = bytes.fromhex(encoded)
        raw[offset : offset + len(patch)] = patch
    raw = raw[: case.get("truncate")]
    assert sha256(raw).hexdigest() == case["sha256"]

    def head_of(name):
        if name is None:
            return None
        ref = positive[name]
        offset, length, sha2, sha3 = ref["head"]
        return ArchiveHead(
            ref["seq"], offset, length, bytes.fromhex(sha2), bytes.fromhex(sha3)
        )

    policy = trust(case.get("mode", NEGATIVE["mode"]))
    name = case.get("omit_grant")
    if name:
        denied = grant(name)
        policy = replace(
            policy,
            ml_signers=tuple(g for g in policy.ml_signers if g != denied),
            hash_signers=tuple(g for g in policy.hash_signers if g != denied),
        )
    if "grant_bounds" in case:
        subject, first, last = case["grant_bounds"]
        original = grant(subject)
        policy = replace(
            policy,
            ml_signers=tuple(
                replace(g, first_sequence=first, last_sequence=last)
                if g == original
                else g
                for g in policy.ml_signers
            ),
        )
    if "extra_ml_grant" in case:
        policy = replace(
            policy, ml_signers=(*policy.ml_signers, grant(case["extra_ml_grant"]))
        )
    if "tsa_grant" in case:
        assert case["expect"] == {"status": "invalid_policy", "head": None}
        with pytest.raises(ValueError, match="multiple roles"):
            replace(policy, time_authorities=(grant(case["tsa_grant"]),))
        return
    if "aligned_crls" in case:
        policy = replace(
            policy,
            aligned_crls=tuple((CORPUS / n).read_bytes() for n in case["aligned_crls"]),
        )
    if "max_crl_age_seconds" in case:
        policy = replace(policy, max_crl_age_seconds=case["max_crl_age_seconds"])
    if "omit_infrastructure_oid" in case:
        policy = replace(
            policy,
            infrastructure_algorithms=policy.infrastructure_algorithms
            - {case["omit_infrastructure_oid"]},
        )
    outcome = verify_certifications(
        bytes(raw),
        policy,
        OpenSSLVerification(tmp_path),
        checkpoint=head_of(case.get("checkpoint")),
        limits=CertificationLimits(**case.get("limits", {})),
        verification_time=datetime.fromisoformat(
            case.get("verification_time", NEGATIVE["verification_time"])
        ),
    )
    assert outcome.status == case["expect"]["status"], outcome.reason
    assert outcome.head == head_of(case["expect"]["head"])
    assert outcome.checkpoint_relation == case["expect"].get(
        "checkpoint_relation", "not_supplied"
    )


@pytest.mark.parametrize("case", MANIFEST["cases"], ids=lambda c: c["name"])
def test_public_chain_agrees_on_whole_and_fragmented_reads(case, tmp_path):
    raw = (CORPUS / case["wire"]).read_bytes()
    provider = OpenSSLVerification(tmp_path)
    policy = trust(case["mode"])
    expected = ArchiveHead(
        case["seq"], *case["head"][:2], *(bytes.fromhex(d) for d in case["head"][2:])
    )
    whole = read(raw, policy, provider, checkpoint=expected)
    assert whole == read(ShortReads(raw), policy, provider, checkpoint=expected)
    assert (whole.status, whole.head) == ("certified", expected)
    assert whole.hashes == whole.signers == (True,) * case["mode"]
    assert whole.checkpoint_relation == "exact"
    mode = "aligned" if case["mode"] == 1 else "archival"
    assert (
        dict(whole.infrastructure_algorithms) == MANIFEST["infrastructure_usage"][mode]
    )


def test_historical_time_and_independent_signer_grants(tmp_path):
    raw = (CORPUS / "archival-1.gts").read_bytes()
    provider = OpenSSLVerification(tmp_path)
    policy = trust()
    early = verify_certifications(
        raw, policy, provider, verification_time=datetime(2020, 1, 1, tzinfo=UTC)
    )
    assert early.status == "untrusted" and early.head is None
    wrong_role = replace(policy, hash_signers=(grant("slh-2"),))
    review = read(raw, wrong_role, provider)
    assert (review.status, review.signers, review.head) == (
        "untrusted",
        (True, None),
        None,
    )

    # A valid certificate can outlive its independently delegated archival authority.
    expired = replace(
        grant("ml-1"),
        valid_from=datetime(2025, 1, 1, tzinfo=UTC),
        valid_until=datetime(2026, 1, 1, tzinfo=UTC),
    )
    scoped = read(raw, replace(policy, ml_signers=(expired,)), provider)
    assert scoped.status == "untrusted" and scoped.signers == (None, True)


def last_carrier(raw, offset):
    parts = BytesIO(raw[offset:])
    decoder = cbor2.CBORDecoder(parts)
    decoder.decode()
    return evidence(decoder.decode()[8])


def test_each_signer_authenticates_the_exact_statement(tmp_path):
    raw = (CORPUS / "archival-1.gts").read_bytes()
    case = next(c for c in MANIFEST["cases"] if c["name"] == "archival-1")
    ev = last_carrier(raw, case["source_extent"])
    st = parse_statement(ev.statement)
    provider = OpenSSLVerification(tmp_path)
    policy = trust()
    when, _, _ = provider.timestamp(ev, policy, OBSERVED, st.sequence)
    for role, signature in enumerate(ev.signatures, 1):
        provider.signer(signature, role, st, ev.statement, policy, ev.crls, when)
        invalid = signature[:-1] + bytes([signature[-1] ^ 1])
        with pytest.raises(CertificationError, match="OpenSSL evidence"):
            provider.signer(invalid, role, st, ev.statement, policy, ev.crls, when)


def test_torn_suffix_and_withheld_checkpoint_preserve_previous_head(tmp_path):
    provider = OpenSSLVerification(tmp_path)
    p = trust()
    first = (CORPUS / "archival-1.gts").read_bytes()
    second = (CORPUS / "archival-2.gts").read_bytes()
    head = read(first, p, provider).head
    newer = read(second, p, provider).head
    tail = read(second[:-1], p, provider, checkpoint=newer)
    assert (tail.status, tail.head) == ("torn", head)
    assert read(first, p, provider, checkpoint=newer).status == "checkpoint_mismatch"


def test_renewal_time_cannot_precede_genesis(tmp_path, monkeypatch):
    provider = OpenSSLVerification(tmp_path)
    verify_time = provider.timestamp
    times = iter((b"00000002", b"00000001"))
    monkeypatch.setattr(certification, "datetime", AsOf)

    def trusted_out_of_order(ev, policy, now, sequence):
        stamp, tsa, infrastructure = verify_time(ev, policy, now, sequence)
        second = datetime(2026, 12, 3, 17, 53, 8, tzinfo=UTC)
        return replace(stamp, second=second, fraction=next(times)), tsa, infrastructure

    monkeypatch.setattr(provider, "timestamp", trusted_out_of_order)
    result = read((CORPUS / "archival-2.gts").read_bytes(), trust(), provider)
    assert result.status == "invalid" and result.head.sequence == 1
    assert result.reason == "renewal timestamp predates its predecessor"
    assert result.time.fraction == b"00000002"

    # The append path verifies the prior head and its new timestamp too.
    times = iter((b"00000002", b"00000001"))
    raw = (CORPUS / "archival-2.gts").read_bytes()
    cut = MANIFEST["cases"][2]["source_extent"]
    ev = last_carrier(raw, cut)
    with pytest.raises(CertificationError, match="predates its predecessor"):
        append_certification(
            raw[:cut],
            trust(),
            provider,
            [
                CertificationSigner(grant(name), lambda subject, sig=sig: sig)
                for name, sig in zip(("ml-1", "slh-1"), ev.signatures, strict=True)
            ],
            crls=ev.crls,
            timestamp=lambda _: ev.timestamp,
        )


def test_der_clock_and_grant_bounds_preserve_fractional_seconds(tmp_path):
    raw = (CORPUS / "archival-1.gts").read_bytes()
    ev = last_carrier(raw, MANIFEST["cases"][1]["source_extent"])
    token = cms.ContentInfo.load(ev.timestamp)
    content = token["content"]["encap_content_info"]["content"]
    info = content.parsed
    whole = info["gen_time"].contents[:-1]
    precise = whole + b".12345600000000000001Z"
    stamp = CertificationTime.from_der_contents(precise)
    assert stamp.isoformat() == "2026-12-03T17:53:08.12345600000000000001+00:00"
    boundary = stamp.second.replace(microsecond=123456)
    stamp_at_boundary = CertificationTime.from_datetime(boundary)
    limited = replace(grant("ml-1"), valid_from=boundary, valid_until=boundary)
    limited.require_grant(stamp_at_boundary, 1)
    with pytest.raises(certification.CertificationUntrusted, match="grant window"):
        limited.require_grant(stamp, 1)
    for invalid in (b".Z", b".0Z", b".10Z", b".1+0000", b",1Z", b""):
        with pytest.raises(CertificationError, match="generation time"):
            CertificationTime.from_der_contents(whole + invalid)
    info["gen_time"] = core.GeneralizedTime(contents=precise)
    token["content"]["encap_content_info"]["content"] = info
    future = replace(ev, timestamp=token.dump())
    with pytest.raises(certification.CertificationUntrusted, match="postdates"):
        OpenSSLVerification(tmp_path).timestamp(future, trust(), boundary, 1)


def test_leap_second_keeps_utc_order_and_counts_toward_crl_age():
    parse = CertificationTime.from_der_contents
    before = parse(b"20161231235959.999Z")
    leap = parse(b"20161231235960Z")
    fraction = parse(b"20161231235960.00000000001Z")
    midnight = parse(b"20170101000000Z")
    assert before < leap < fraction < midnight
    assert fraction.isoformat() == "2016-12-31T23:59:60.00000000001+00:00"
    with pytest.raises(CertificationError, match="generation time"):
        parse(b"20171231235960Z")
    grant_end = replace(
        grant("ml-1"), valid_from=before.second, valid_until=before.second
    )
    with pytest.raises(certification.CertificationUntrusted, match="grant window"):
        grant_end.require_grant(leap, 1)

    leaf = x509.load_der_x509_certificate(grant("ml-1").certificate)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(leaf.issuer)
        .last_update(before.second)
        .next_update(datetime(2017, 1, 2, tzinfo=UTC))
        .sign(ed25519.Ed25519PrivateKey.generate(), None)
    )
    _status_at(crl, leaf, leap, 1, None)
    _status_at(crl, leaf, midnight, 2, None)
    for expired in (fraction, midnight):
        with pytest.raises(
            certification.CertificationUntrusted, match="permitted maximum"
        ):
            _status_at(crl, leaf, expired, 1, None)


def test_predecessor_and_both_hashes_are_checked_before_authority(tmp_path):
    p = trust()
    provider = OpenSSLVerification(tmp_path)
    raw = (CORPUS / "archival-2.gts").read_bytes()
    case = next(c for c in MANIFEST["cases"] if c["name"] == "archival-2")
    offset = case["source_extent"]
    ev = last_carrier(raw, offset)
    statement = parse_statement(ev.statement)

    def judge(st):
        frame, commit = carrier(replace(ev, statement=st.encode()).encode())
        return read(raw[:offset] + HEADER + frame + commit, p, provider)

    for i in range(2):
        digests = list(statement.hashes)
        digests[i] = bytes(64)
        result = judge(replace(statement, hashes=tuple(digests)))
        assert result.status == "invalid" and not result.hashes[i]
        assert result.hashes[1 - i] and result.head.sequence == 1
    result = judge(replace(statement, previous=replace(statement.previous, offset=0)))
    assert result.status == "invalid" and result.head.sequence == 1


def test_crl_budget_spans_the_scan_and_append(tmp_path):
    provider = OpenSSLVerification(tmp_path)
    policy = trust()
    first = (CORPUS / "archival-1.gts").read_bytes()
    second = (CORPUS / "archival-2.gts").read_bytes()
    head = read(first, policy, provider).head
    limits = CertificationLimits(crls=1)
    result = read(second, policy, provider, limits=limits)
    assert (result.status, result.head) == ("refused", head)
    assert result.reason == "too many CRLs"

    def unexpected_signing(_message):
        pytest.fail("CRL exhaustion must be detected before signing")

    with pytest.raises(CertificationRefusal, match="too many CRLs"):
        append_certification(
            first,
            policy,
            provider,
            [
                CertificationSigner(grant("ml-1"), unexpected_signing),
                CertificationSigner(grant("slh-1"), unexpected_signing),
            ],
            crls=((CORPUS / "issuer.crl.der").read_bytes(),),
            timestamp=unexpected_signing,
            limits=limits,
        )


def test_writer_budgets_apply_to_completed_carrier(tmp_path, monkeypatch):
    raw = (CORPUS / "archival-1.gts").read_bytes()
    source = (CORPUS / "source.gts").read_bytes()
    ev = last_carrier(raw, len(source))
    policy = trust()
    provider = OpenSSLVerification(tmp_path)

    monkeypatch.setattr(certification, "datetime", AsOf)

    def fixed(expected, value):
        def provide(message):
            assert message == expected
            return value

        return provide

    signers = [
        CertificationSigner(grant(name), fixed(ev.statement, signature))
        for name, signature in zip(("ml-1", "slh-1"), ev.signatures, strict=True)
    ]
    options = dict(crls=ev.crls, timestamp=fixed(ev.timestamp_subject(), ev.timestamp))
    assert (
        source + append_certification(source, policy, provider, signers, **options)
        == raw
    )
    for limits in (
        CertificationLimits(links=0),
        CertificationLimits(items=4),
        CertificationLimits(crls=0),
        CertificationLimits(crypto_operations=7),
        CertificationLimits(scan_bytes=len(raw) - 1),
        CertificationLimits(evidence_bytes=len(ev.encode()) - 1),
    ):
        with pytest.raises(CertificationRefusal):
            append_certification(
                source, policy, provider, signers, limits=limits, **options
            )
        assert read(raw, policy, provider, limits=limits).status == "refused"


def test_opener_and_cbor_depth_are_checked_before_signing(tmp_path):
    provider = OpenSSLVerification(tmp_path)
    p = trust()
    assert read(cbor2.dumps([1, 2]), p, provider).status == "invalid"
    source = (CORPUS / "source.gts").read_bytes()
    assert read(source, p, provider).status == "absent"
    raw = (CORPUS / "archival-1.gts").read_bytes()
    for prefix in (b"", raw):
        opener = encode_resync(Header(), offset=len(prefix))
        differing_id = opener[:-1] + bytes([opener[-1] ^ 1])
        result = read(prefix + differing_id, p, provider)
        assert result.status == ("uncertified_suffix" if prefix else "absent")
    frame_start = len(source) + len(HEADER)
    assert raw[frame_start : frame_start + 3] == bytes([0x8B, 2, 20])
    malformed = raw[: frame_start + 2] + bytes([0x18]) + raw[frame_start + 2 :]
    assert read(malformed, p, provider).status == "invalid"
    assert (
        read(source + bytes([0x81]) * 1024 + b"\x00", p, provider).status == "refused"
    )
