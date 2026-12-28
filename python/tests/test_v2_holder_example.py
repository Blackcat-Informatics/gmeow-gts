# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Application comparisons for the synthetic holder assets in FX-117.

The direct issuer grant covers reconstruction and issuer authentication only.
Neither credential comes with a presentation proof or a live status service.
"""

import json
from base64 import urlsafe_b64decode, urlsafe_b64encode
from datetime import datetime
from hashlib import sha256

import cbor2
import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from _application_example import EXAMPLES, read_example, unit
from gts.v2.pack import decode_pack

FIXTURE = json.loads((EXAMPLES / "holder.json").read_bytes())
VIEWS = {row["view"]: row for row in FIXTURE["cases"]}
AT = datetime.fromisoformat(FIXTURE["evaluation_time"])


def decode64(text):
    return urlsafe_b64decode(text + b"=" * (-len(text) % 4))


def issuer():
    jwk = FIXTURE["issuer"]
    assert (jwk["kty"], jwk["crv"]) == ("EC", "P-256")
    return ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(),
        b"\x04" + decode64(jwk["x"].encode()) + decode64(jwk["y"].encode()),
    )


def verify_es256(signature, message):
    if len(signature) != 64:
        raise InvalidSignature
    der = encode_dss_signature(
        int.from_bytes(signature[:32]), int.from_bytes(signature[32:])
    )
    issuer().verify(der, message, ec.ECDSA(hashes.SHA256()))


def verify_sd_jwt(raw):
    jwt, disclosure, end = raw.split(b"~")
    assert not end
    header, claims, signature = jwt.split(b".")
    assert json.loads(decode64(header)) == {"alg": "ES256", "typ": "dc+sd-jwt"}
    verify_es256(decode64(signature), header + b"." + claims)
    body = json.loads(decode64(claims))
    assert body["iss"] == "https://issuer.example"
    assert body["vct"] == "https://issuer.example/age"
    assert body["iat"] <= AT.timestamp() < body["exp"]
    assert body["_sd_alg"] == "sha-256"
    digest = urlsafe_b64encode(sha256(disclosure).digest()).rstrip(b"=")
    if body["_sd"] != [digest.decode("ascii")]:
        raise ValueError("unbound disclosure")
    _, identifier, value = json.loads(decode64(disclosure))
    return identifier, value


def verify_mdoc(raw):
    obj = cbor2.loads(raw)
    if cbor2.dumps(obj) != raw:
        raise ValueError("changed issuer item encoding")
    protected, headers, payload, signature = obj["issuerAuth"]
    assert cbor2.loads(protected) == {1: -7}
    certificate = x509.load_der_x509_certificate(headers[33])
    assert certificate.public_key() == issuer()
    assert certificate.not_valid_before_utc <= AT < certificate.not_valid_after_utc
    verify_es256(signature, cbor2.dumps(["Signature1", protected, b"", payload]))
    mso_bytes = cbor2.loads(payload)
    assert mso_bytes.tag == 24
    mso = cbor2.loads(mso_bytes.value)
    assert mso["docType"] == "org.example.age.1"
    assert mso["version"] == "1.0" and mso["digestAlgorithm"] == "SHA-256"
    validity = mso["validityInfo"]
    assert validity["signed"] <= validity["validFrom"] <= AT < validity["validUntil"]
    namespace = "org.example.age"
    assert list(obj["nameSpaces"]) == [namespace]
    (tagged,) = obj["nameSpaces"][namespace]
    assert tagged.tag == 24
    item = cbor2.loads(tagged.value)
    digest = sha256(cbor2.dumps(tagged)).digest()
    if mso["valueDigests"] != {namespace: {item["digestID"]: digest}}:
        raise ValueError("unbound issuer item")
    return item["elementIdentifier"], item["elementValue"]


def admit(raw, comparison, *, audience, fresh):
    if audience != "holder" or not fresh:
        raise PermissionError("release withheld")
    if comparison["pin"] != [[1, unit(raw).hex()], len(raw)]:
        raise ValueError("substituted member")
    return raw


@pytest.fixture(scope="module")
def assets():
    data = (EXAMPLES / FIXTURE["input_file"]).read_bytes()
    assert len(data) == FIXTURE["length"]
    assert sha256(data).hexdigest() == FIXTURE["sha256"]
    view = VIEWS["holder"]
    read = read_example(data, [FIXTURE["external_segment_key"]], "holder.json/holder")
    assert not read.findings and read.coverage.left_out == 0
    (segment,) = read.wire.segments
    assert segment.frames[-1].envelope.identifier.hex() == FIXTURE["commit"]
    assert [f.frame_type for f in segment.frames] == [17, 18, 18, 14]
    (pack,) = read.blob_segments
    assert [d.location.member for d in pack.declarations] == view["complete_members"]
    members = []
    for d, expected in zip(
        pack.declarations, FIXTURE["private_comparisons"], strict=True
    ):
        assert d.location.position == 2 and d.location.member == expected["member"]
        assert d.state == "complete"
        raw = admit(d.bytes(), expected, audience="holder", fresh=True)
        assert d.name == (1, unit(raw))
        assert len(raw) == expected["length"]
        assert sha256(raw).hexdigest() == expected["sha256"]
        assert all(
            secret not in data for secret in (raw, unit(raw), sha256(raw).digest())
        )
        members.append(raw)
    # Only clear members may feed this example's public export and search.
    clear = {f.position for f in segment.frames if f.frame_type != 18}
    exported = [d.bytes() for d in pack.declarations if d.location.position in clear]
    assert exported == VIEWS["public-export"]["assets"] == []
    for raw in members:
        needle = raw[:16]
        assert any(needle in body for body in members)
        assert not any(needle in body for body in exported)
    assert bytes.fromhex(FIXTURE["external_segment_key"][1]) not in data
    return members


def test_issuer_authentication_and_substitution(assets):
    jwt, mdoc = assets
    assert verify_sd_jwt(jwt) == verify_mdoc(mdoc) == ("over_18", True)
    compact, _, _ = jwt.split(b"~")
    with pytest.raises(ValueError, match="unbound disclosure"):
        verify_sd_jwt(compact + b"~W10~")
    altered = cbor2.loads(mdoc)
    (tagged,) = altered["nameSpaces"]["org.example.age"]
    item = cbor2.loads(tagged.value)
    encoded = cbor2.dumps(tagged)
    with pytest.raises(ValueError, match="changed issuer item encoding"):
        verify_mdoc(mdoc.replace(encoded, bytes.fromhex("d90018") + encoded[2:]))
    item["elementValue"] = False
    altered["nameSpaces"]["org.example.age"] = [cbor2.CBORTag(24, cbor2.dumps(item))]
    with pytest.raises(ValueError, match="unbound issuer item"):
        verify_mdoc(cbor2.dumps(altered))
    bad_auth = cbor2.loads(mdoc)
    bad_auth["issuerAuth"][3] = bytes(64)
    for verify, forged in (
        (
            verify_sd_jwt,
            compact.rsplit(b".", 1)[0]
            + b"."
            + urlsafe_b64encode(bytes(64)).rstrip(b"=")
            + b"~~",
        ),
        (verify_mdoc, cbor2.dumps(bad_auth)),
    ):
        with pytest.raises(InvalidSignature):
            verify(forged)


def verifier_log(credential, verify, requested):
    identifier, _ = verify(credential)
    if identifier not in requested:
        raise PermissionError("unsolicited attribute")
    return cbor2.dumps({"requested": requested, "presented": [identifier]})


def test_transient_verifier_output(assets):
    # The protected log lists attribute identifiers and holds no value.
    expected = {"requested": ["over_18"], "presented": ["over_18"]}
    view = VIEWS["verifier-wallet"]
    for raw, verify in zip(assets, (verify_sd_jwt, verify_mdoc), strict=True):
        # Compare the entire serialized output, including any unexpected fields.
        log = cbor2.loads(verifier_log(raw, verify, ["over_18"]))
        assert log == expected
        assert log.get("values", []) == view["persistent_received_values"] == []
        assert (
            log.get("credentials", []) == view["persistent_received_credentials"] == []
        )
        with pytest.raises(PermissionError, match="unsolicited"):
            verifier_log(raw, verify, ["birth_date"])


def test_repack_and_release_controls(assets):
    # Reorder the private pack and resolve by P4 name rather than old position.
    directory = [[2, [unit(raw), [1]], len(raw)] for raw in reversed(assets)]
    payload = cbor2.dumps([directory, b"".join(reversed(assets))])
    members = decode_pack(
        payload, member_count=2, unit_length=sum(map(len, assets)), registry_version=3
    )
    by_digest = {m.digest: bytes(m.body) for m in members}
    for original, expected in zip(assets, FIXTURE["private_comparisons"], strict=True):
        raw = by_digest[bytes.fromhex(expected["pin"][0][1])]
        assert admit(raw, expected, audience="holder", fresh=True) == original
        with pytest.raises(ValueError, match="substituted"):
            admit(
                raw[:-1] + bytes([raw[-1] ^ 1]), expected, audience="holder", fresh=True
            )
        for audience, fresh in (("public", True), ("holder", False)):
            with pytest.raises(PermissionError):
                admit(raw, expected, audience=audience, fresh=fresh)


def test_keyless_search_and_export():
    data = (EXAMPLES / FIXTURE["input_file"]).read_bytes()
    missing = VIEWS["no-key"]
    read = read_example(data, [], "holder.json/no-key")
    (finding,) = read.findings
    assert [finding.code, finding.position, finding.count] == missing["finding"]
    assert read.opaque_reasons == {
        (0, pos): "missing_key" for pos in missing["opaque_items"]
    }
    assert read.coverage.left_out == read.visibility.unopened_sealed == 2
    public = VIEWS["public-export"]
    assert list(read.blob_segments[0].declarations) == public["assets"] == []
    assert list(read.fold.records.bindings) == public["bindings"] == []
    indexes = [
        f.position for f in read.wire.segments[0].frames if f.frame_type in (25, 26)
    ]
    assert indexes == public["indexes"] == []
