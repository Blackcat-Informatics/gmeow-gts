# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P11 observations: certification carriers, evidence and archive heads.

The trust policy, grants and verification clock are built from the corpus materials the way
`python/tests/test_v2_certification.py` builds them; the outcomes come from
`gts.v2.certification.verify_certifications` with the OpenSSL provider.
"""

import tempfile
from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha512
from io import BytesIO
from pathlib import Path

import cbor2
import check_v2_conformance as suite
from python_operations import NotComputed

from gts.v2._certification_wire import ArchiveHead, evidence, parse_statement
from gts.v2.certification import (
    Authority,
    CertificationLimits,
    CertificationTrust,
    OpenSSLVerification,
    verify_certifications,
)

P11 = suite.ROOT / "P11"
SCRATCH = suite.ROOT.parents[1] / ".stage"
MANIFEST_NAME = "P11/manifest.json"
NEGATIVE_NAME = "P11/negative.json"
GRANTS = ("ml-1", "ml-2", "slh-1", "slh-2")


def _load(name):
    return suite.description(
        suite.ROOT / name, suite.manifest(suite.ROOT)[1][name]
    )


def _grant(manifest, name):
    first, last = manifest["grant_sequences"][name]
    return Authority(
        (P11 / (name + ".der")).read_bytes(),
        (P11 / "root.der").read_bytes(),
        first_sequence=first,
        last_sequence=last,
    )


def _trust(manifest, policy):
    grant = lambda name: _grant(manifest, name)  # noqa: E731
    return CertificationTrust(
        bytes.fromhex(manifest["archive"]),
        manifest["purpose"],
        policy,
        (grant("ml-1"), grant("ml-2")),
        (grant("slh-1"), grant("slh-2")),
        (grant("tsa"),),
        frozenset({manifest["timestamp_policy"]}),
        aligned_crls=tuple((P11 / n).read_bytes() for n in manifest["aligned_crls"])
        if policy == 1
        else (),
        max_crl_age_seconds=manifest["max_crl_age_seconds"],
        infrastructure_algorithms=frozenset(manifest["infrastructure_algorithms"]),
    )


def _verify(raw, policy, **options):
    SCRATCH.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
        return verify_certifications(
            raw, policy, OpenSSLVerification(Path(directory)), **options
        )


def _last_carrier(raw, offset):
    stream = BytesIO(raw[offset:])
    decoder = cbor2.CBORDecoder(stream)
    decoder.decode()
    return evidence(decoder.decode()[8])


def _reference(head):
    return [head.offset, head.length, head.sha512.hex(), head.sha3_512.hex()]


def _positive_heads(manifest):
    """Verified head of each positive case, to name the head a negative case reaches."""
    heads = {}
    for case in manifest["cases"]:
        result = _verify(
            (P11 / case["wire"]).read_bytes(),
            _trust(manifest, case["mode"]),
            verification_time=datetime(2027, 1, 1, tzinfo=UTC),
        )
        heads[case["name"]] = result.head
    return heads


def manifest_case(job, expected, doc, corpus):
    manifest = _load(MANIFEST_NAME)
    case = manifest["cases"][int(job["id"].rpartition("#")[2])]
    raw = (P11 / case["wire"]).read_bytes()
    result = _verify(
        raw,
        _trust(manifest, case["mode"]),
        verification_time=datetime(2027, 1, 1, tzinfo=UTC),
    )
    names = {
        sha512((P11 / (name + ".der")).read_bytes()).hexdigest(): name
        for name in GRANTS
    }
    signers = [
        pin.hex() for pin in result.authority_fingerprints[: len(result.signers)]
    ]
    statement = parse_statement(_last_carrier(raw, result.head.offset).statement)
    timestamp = None
    imprint = None
    if result.time is not None:
        timestamp = result.time.second.strftime("Time stamp: %b %d %H:%M:%S %Y GMT")
        imprint = sha512(
            _last_carrier(raw, result.head.offset).timestamp_subject()
        ).hexdigest()
    return {
        "seq": result.head.sequence,
        "signer_names": [names[pin] for pin in signers],
        "signer_cert_sha512": signers,
        "parent": None
        if statement.previous is None
        else _reference(statement.previous),
        "head": _reference(result.head),
        "hashes": [digest.hex() for digest in statement.hashes],
        "timestamp_imprint_sha512": imprint,
        "timestamp": timestamp,
        "valid": result.status == "certified",
    }


def negative_case(job, expected, doc, corpus):
    manifest = _load(MANIFEST_NAME)
    case = doc["cases"][int(job["id"].rpartition("#")[2])]
    heads = _positive_heads(manifest)

    def named(head):
        if head is None:
            return None
        (name,) = [n for n, known in heads.items() if known == head]
        return name

    def head_of(name):
        return None if name is None else heads[name]

    policy = _trust(manifest, case.get("mode", doc["mode"]))
    if "tsa_grant" in case:
        try:
            replace(policy, time_authorities=(_grant(manifest, case["tsa_grant"]),))
        except ValueError:
            return {"expect": {"status": "invalid_policy", "head": None}}
        raise ValueError(f"{job['id']}: a timestamp authority was accepted as a signer")
    raw = bytes(corpus.derive(job["input_file"], job.get("recipe", {})))
    if "omit_grant" in case:
        denied = _grant(manifest, case["omit_grant"])
        policy = replace(
            policy,
            ml_signers=tuple(g for g in policy.ml_signers if g != denied),
            hash_signers=tuple(g for g in policy.hash_signers if g != denied),
        )
    if "grant_bounds" in case:
        subject, first, last = case["grant_bounds"]
        original = _grant(manifest, subject)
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
            policy,
            ml_signers=(*policy.ml_signers, _grant(manifest, case["extra_ml_grant"])),
        )
    if "aligned_crls" in case:
        policy = replace(
            policy,
            aligned_crls=tuple((P11 / n).read_bytes() for n in case["aligned_crls"]),
        )
    if "max_crl_age_seconds" in case:
        policy = replace(policy, max_crl_age_seconds=case["max_crl_age_seconds"])
    if "omit_infrastructure_oid" in case:
        policy = replace(
            policy,
            infrastructure_algorithms=policy.infrastructure_algorithms
            - {case["omit_infrastructure_oid"]},
        )
    outcome = _verify(
        raw,
        policy,
        checkpoint=head_of(case.get("checkpoint")),
        limits=CertificationLimits(**case.get("limits", {})),
        verification_time=datetime.fromisoformat(
            case.get("verification_time", doc["verification_time"])
        ),
    )
    observed = {"status": outcome.status, "head": named(outcome.head)}
    if outcome.checkpoint_relation != "not_supplied":
        observed["checkpoint_relation"] = outcome.checkpoint_relation
    return {"expect": observed}


def admission(job, expected, doc, corpus):
    raise NotComputed(
        "the Python generic reader does not judge certification carriers "
        "(frame type 20 reads as unknown_frame_type), so it computes no first "
        "generic finding, step or reason"
    )


ENTRIES = {
    "P11/admission.json": admission,
    MANIFEST_NAME: manifest_case,
    NEGATIVE_NAME: negative_case,
}
