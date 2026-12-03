# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Verify P11 CMS and RFC 3161 evidence against explicit offline authorities."""

from __future__ import annotations

import subprocess
from calendar import timegm
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha512, shake_256
from pathlib import Path
from tempfile import TemporaryDirectory

from asn1crypto import algos, cms, core, tsp  # type: ignore[import-untyped]
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from ._certification_wire import (
    CertificationError,
    CertificationRefusal,
    CertificationUntrusted,
    Evidence,
    Policy,
    Statement,
)

_DATA = "1.2.840.113549.1.7.1"
_SIGNED = "1.2.840.113549.1.7.2"
_TST = "1.2.840.113549.1.9.16.1.4"
_SHA512 = "2.16.840.1.101.3.4.2.3"
_SHAKE = "2.16.840.1.101.3.4.2.12"
_ML87 = "2.16.840.1.101.3.4.3.19"
_SLH = "2.16.840.1.101.3.4.3.24"


@dataclass(frozen=True, order=True)
class CertificationTime:
    """A whole UTC second and its canonical decimal fraction, at DER precision."""

    second: datetime
    fraction: bytes = b""

    def __post_init__(self) -> None:
        if self.second.tzinfo is not UTC or self.second.microsecond:
            raise ValueError("certification time requires a whole UTC second")
        if self.fraction and (
            not self.fraction.isdigit() or self.fraction.endswith(b"0")
        ):
            raise ValueError("noncanonical certification time fraction")

    @classmethod
    def from_datetime(cls, clock: datetime) -> CertificationTime:
        if clock.utcoffset() is None:
            raise ValueError("certification time requires a time zone")
        utc = clock.astimezone(UTC)
        return cls(
            utc.replace(microsecond=0),
            f"{utc.microsecond:06}".rstrip("0").encode("ascii"),
        )

    @classmethod
    def from_der_contents(cls, raw: bytes) -> CertificationTime:
        fixed, point, fraction = raw.removesuffix(b"Z").partition(b".")
        if (
            not raw.endswith(b"Z")
            or len(fixed) != 14
            or not fixed.isdigit()
            or (point and not fraction)
        ):
            raise CertificationError("noncanonical RFC 3161 generation time")
        try:
            second = datetime(
                int(fixed[:4]),
                int(fixed[4:6]),
                int(fixed[6:8]),
                int(fixed[8:10]),
                int(fixed[10:12]),
                int(fixed[12:14]),
                tzinfo=UTC,
            )
            return cls(second, fraction)
        except ValueError as exc:
            raise CertificationError("invalid RFC 3161 generation time") from exc

    def isoformat(self) -> str:
        date = self.second.replace(tzinfo=None).isoformat()
        digits = "." + self.fraction.decode("ascii") if self.fraction else ""
        return f"{date}{digits}+00:00"


@dataclass(frozen=True)
class Authority:
    """Exact DER leaf certificate and its externally trusted issuing CA."""

    certificate: bytes
    issuer: bytes
    valid_from: datetime | None = None
    valid_until: datetime | None = None

    def __post_init__(self) -> None:
        for bound in (self.valid_from, self.valid_until):
            if bound is not None and bound.utcoffset() is None:
                raise ValueError("authority grant time must include a time zone")
        if (
            self.valid_from is not None
            and self.valid_until is not None
            and self.valid_from > self.valid_until
        ):
            raise ValueError("authority grant ends before it begins")

    def require_grant(self, when: CertificationTime) -> None:
        if (
            self.valid_from is not None
            and when < CertificationTime.from_datetime(self.valid_from)
        ) or (
            self.valid_until is not None
            and when > CertificationTime.from_datetime(self.valid_until)
        ):
            raise CertificationUntrusted("certificate outside authority grant window")

    @property
    def fingerprint(self) -> bytes:
        return sha512(self.certificate).digest()


@dataclass(frozen=True)
class CertificationTrust:
    """Grants apply to this archive, purpose and suite only.

    A tuple can contain historical and replacement keys for one role. Their
    grants and certificate validity are evaluated at the time of the claim.
    """

    archive: bytes
    purpose: str
    policy: Policy
    ml_signers: tuple[Authority, ...]
    hash_signers: tuple[Authority, ...] = ()
    time_authorities: tuple[Authority, ...] = ()
    timestamp_policies: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.archive, bytes)
            or len(self.archive) != 32
            or not 1 <= len(self.purpose.encode()) <= 255
            or type(self.policy) is not int
            or self.policy not in (1, 2)
            or not self.ml_signers
        ):
            raise ValueError("invalid certification trust scope")
        if self.policy == 2 and not (
            self.hash_signers and self.time_authorities and self.timestamp_policies
        ):
            raise ValueError("archival trust requires both signing roles and a TSA")
        groups = [self.ml_signers, self.hash_signers, self.time_authorities]
        pins = [x.fingerprint for group in groups for x in group]
        if len(pins) != len(set(pins)):
            raise ValueError("certificate assigned to multiple grants")
        assigned: set[bytes] = set()
        for authorities in groups:
            keys = {
                asn1_x509.Certificate.load(a.certificate, strict=True).public_key.dump()
                for a in authorities
            }
            if keys & assigned:
                raise ValueError("public key assigned to multiple roles")
            assigned.update(keys)


def _bounded_der(data: bytes) -> None:
    """Bound constructed ASN.1 before the schema parser or crypto provider runs."""
    if not data or data[0] != 0x30:
        raise CertificationError("expected a DER sequence")
    # In the CMS, X.509 and TSTInfo grammars a universal SET is a SET OF.
    # Its complete encoded children must appear in ascending DER order.
    ordered_sets: dict[int, bytes] = {}
    ends = [len(data)]
    offset = 0
    nodes = 0
    while ends:
        end = ends[-1]
        if offset == end:
            ordered_sets.pop(len(ends), None)
            ends.pop()
            continue
        start = offset
        tag = data[offset]
        offset += 1
        if tag & 31 == 31 or offset >= end:
            raise CertificationError("unsupported or truncated DER tag")
        length = data[offset]
        offset += 1
        if length & 128:
            width = length & 127
            if not 1 <= width <= 4 or offset + width > end or not data[offset]:
                raise CertificationError("invalid DER length")
            length = int.from_bytes(data[offset : offset + width], "big")
            offset += width
            if length < 128:
                raise CertificationError("nonminimal DER length")
        child_end = offset + length
        if child_end > end or (start == 0 and child_end != len(data)):
            raise CertificationError("DER extent mismatch")
        nodes += 1
        if len(ends) > 48 or nodes > 16384:
            raise CertificationRefusal("ASN.1 work limit")
        if tag & 0xC0 == 0:
            number = tag & 31
            if not number or bool(tag & 32) != (number in (16, 17)):
                raise CertificationError("invalid DER universal tag")
            if number in (2, 10) and (
                not length
                or length > 1
                and (
                    data[offset] == 0
                    and data[offset + 1] < 0x80
                    or data[offset] == 0xFF
                    and data[offset + 1] >= 0x80
                )
            ):
                raise CertificationError("nonminimal DER integer")
            if number == 1 and (length != 1 or data[offset] not in (0, 0xFF)):
                raise CertificationError("noncanonical DER boolean")
            if number == 5 and length:
                raise CertificationError("nonempty DER NULL")
        if len(ends) in ordered_sets:
            child = data[start:child_end]
            if child < ordered_sets[len(ends)]:
                raise CertificationError("unordered DER set")
            ordered_sets[len(ends)] = child
        if tag & 32:
            ends.append(child_end)
            if tag == 0x31:
                ordered_sets[len(ends)] = b""
        else:
            offset = child_end


def _signed(raw: bytes, content_type: str, *, detached: bool):
    _bounded_der(raw)
    ci = cms.ContentInfo.load(raw, strict=True)
    if ci["content_type"].dotted != _SIGNED:
        raise CertificationError("expected CMS SignedData")
    sd = ci["content"]
    encap = sd["encap_content_info"]
    if encap["content_type"].dotted != content_type:
        raise CertificationError("invalid CMS content type")
    if (
        encap["content"].contents == b"" and encap["content"].native is None
    ) != detached:
        raise CertificationError("wrong CMS detached content state")
    if len(sd["signer_infos"]) != 1 or len(sd["digest_algorithms"]) != 1:
        raise CertificationError("ambiguous CMS signer or digest")
    si = sd["signer_infos"][0]
    sid = si["sid"]
    version = si["version"].native
    if (
        sd["version"].native not in {"v1", "v3", "v4", "v5"}
        or (sid.name, version)
        not in {("issuer_and_serial_number", "v1"), ("subject_key_identifier", "v3")}
        or (version == "v3" and sd["version"].native == "v1")
    ):
        raise CertificationError("CMS version disagrees with signer identifier")
    if sd["digest_algorithms"][0].dump() != si["digest_algorithm"].dump():
        raise CertificationError("CMS digest algorithm mismatch")
    attrs = si["signed_attrs"]
    if len(attrs) > 16:
        raise CertificationRefusal("too many CMS signed attributes")
    values = {}
    previous = b""
    for attr in attrs:
        encoded = attr.dump()
        if encoded < previous:
            raise CertificationError("unordered CMS signed attributes")
        previous = encoded
        name = attr["type"].native
        if not len(attr["values"]):
            raise CertificationError("empty CMS signed attribute")
        if name in {"content_type", "message_digest"}:
            if name in values or len(attr["values"]) != 1:
                raise CertificationError("duplicate or ambiguous signed attribute")
            values[name] = attr["values"][0]
    if "content_type" not in values or values["content_type"].dotted != content_type:
        raise CertificationError("missing or invalid signed content type")
    if "message_digest" not in values:
        raise CertificationError("missing signed message digest")
    return sd, si, values


def _pem_cert(der: bytes) -> bytes:
    return x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)


class OpenSSLVerification:
    """Offline CMS path validation using a PQ-capable OpenSSL executable."""

    def __init__(self, scratch: Path, *, executable: str = "openssl") -> None:
        self.scratch = scratch.resolve()
        self.executable = executable

    def _run(
        self,
        args: list[str],
        data: bytes,
        cwd: Path,
        *,
        failure: type[CertificationError] = CertificationError,
    ) -> None:
        try:
            result = subprocess.run(
                [self.executable, *args],
                cwd=cwd,
                input=data,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                check=False,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise CertificationRefusal("OpenSSL verification unavailable") from exc
        if result.returncode:
            if any(
                word in result.stderr.lower()
                for word in (
                    b"algorithm not supported",
                    b"unsupported algorithm",
                    b"provider signature not supported",
                    b"operation not supported",
                    b"unknown option",
                    b"unknown cipher",
                )
            ):
                raise CertificationRefusal("required OpenSSL operation unavailable")
            raise failure(
                "OpenSSL evidence verification failed: "
                + result.stderr[-512:].decode(errors="replace")
            )

    def _path(
        self,
        folder: Path,
        auth: Authority,
        crls: tuple[bytes, ...],
        when: CertificationTime,
        require_status: bool,
    ) -> list[str]:
        auth.require_grant(when)
        leaf = x509.load_der_x509_certificate(auth.certificate)
        try:
            if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise CertificationUntrusted("signing authority must be an end entity")
        except x509.ExtensionNotFound:
            pass
        try:
            usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
            if not (usage.digital_signature or usage.content_commitment):
                raise CertificationUntrusted("certificate key usage forbids signing")
        except x509.ExtensionNotFound:
            pass
        (folder / "leaf.pem").write_bytes(_pem_cert(auth.certificate))
        ca = _pem_cert(auth.issuer)
        for der in crls:
            _bounded_der(der)
            ca += x509.load_der_x509_crl(der).public_bytes(serialization.Encoding.PEM)
        (folder / "ca.pem").write_bytes(ca)
        args = [
            "-CAfile",
            "ca.pem",
            "-no-CApath",
            "-no-CAstore",
            "-attime",
            str(timegm(when.second.utctimetuple())),
        ]
        if require_status or crls:
            args.append("-crl_check")
        self._run(
            ["verify", "-purpose", "any", *args, "leaf.pem"],
            b"",
            folder,
            failure=CertificationUntrusted,
        )
        return args

    def signer(
        self,
        raw: bytes,
        role: int,
        statement: Statement,
        subject: bytes,
        trust: CertificationTrust,
        crls: tuple[bytes, ...],
        when: CertificationTime,
    ) -> None:
        _, si, attrs = _signed(raw, _DATA, detached=True)
        shake = statement.policy == 2 and role == 1
        expected_hash = (
            shake_256(subject).digest(64) if shake else sha512(subject).digest()
        )
        algorithm = si["signature_algorithm"]
        digest = si["digest_algorithm"]
        if (
            algorithm["algorithm"].dotted != (_ML87 if role == 1 else _SLH)
            or len(algorithm["parameters"].dump()) != 0
            or digest["algorithm"].dotted != (_SHAKE if shake else _SHA512)
            or len(digest["parameters"].dump()) != 0
            or attrs["message_digest"].native != expected_hash
        ):
            raise CertificationError("CMS suite or statement digest mismatch")
        grants = trust.ml_signers if role == 1 else trust.hash_signers
        grant = next(
            (x for x in grants if x.fingerprint == statement.signers[role - 1]), None
        )
        if grant is None:
            raise CertificationUntrusted("signing certificate lacks role grant")
        spki = asn1_x509.Certificate.load(grant.certificate).public_key.dump()
        key_algorithm = algos.AlgorithmIdentifier.load(
            core.Sequence.load(spki)[0].dump()
        )
        if (
            key_algorithm["algorithm"].dotted != algorithm["algorithm"].dotted
            or key_algorithm["parameters"].dump()
        ):
            raise CertificationError("certificate key is outside the signature suite")
        with TemporaryDirectory(dir=self.scratch) as tmp:
            folder = Path(tmp)
            args = self._path(folder, grant, crls, when, statement.policy == 2)
            (folder / "statement").write_bytes(subject)
            self._run(
                [
                    "cms",
                    "-verify",
                    "-binary",
                    "-inform",
                    "DER",
                    "-nointern",
                    "-certfile",
                    "leaf.pem",
                    "-purpose",
                    "any",
                    "-content",
                    "statement",
                    *args,
                ],
                raw,
                folder,
            )

    def timestamp(
        self, ev: Evidence, trust: CertificationTrust, verification_time: datetime
    ) -> CertificationTime:
        if ev.timestamp is None:
            raise CertificationError("missing archival timestamp")
        sd, si, _ = _signed(ev.timestamp, _TST, detached=False)
        raw_info = sd["encap_content_info"]["content"].contents
        _bounded_der(raw_info)
        info = tsp.TSTInfo.load(raw_info, strict=True)
        imprint = info["message_imprint"]
        if (
            info["version"].native != "v1"
            or imprint["hash_algorithm"]["algorithm"].dotted != _SHA512
            or imprint["hash_algorithm"]["parameters"].dump() not in (b"", b"\x05\x00")
            or imprint["hashed_message"].native
            != sha512(ev.timestamp_subject()).digest()
        ):
            raise CertificationError("timestamp policy or evidence imprint mismatch")
        when = CertificationTime.from_der_contents(info["gen_time"].contents)
        if info["policy"].dotted not in trust.timestamp_policies:
            raise CertificationUntrusted("timestamp policy lacks a grant")
        if when > CertificationTime.from_datetime(verification_time):
            raise CertificationUntrusted("timestamp postdates the verification time")
        if any(ext["critical"].native for ext in info["extensions"]):
            raise CertificationRefusal("unknown critical timestamp extension")
        # Match the SID using an external grant. The CMS verification below
        # restricts the actual signing key, including for issuer/serial collisions.
        candidates = []
        for authority in trust.time_authorities:
            cert = asn1_x509.Certificate.load(authority.certificate)
            sid = si["sid"]
            if sid.name == "issuer_and_serial_number":
                named = (
                    sid.chosen["issuer"].dump() == cert.issuer.dump()
                    and sid.chosen["serial_number"].native == cert.serial_number
                )
            else:
                named = sid.chosen.native == cert.key_identifier
            if named:
                candidates.append(authority)
        if len(candidates) != 1:
            raise CertificationUntrusted("timestamp signer lacks a unique TSA grant")
        authority = candidates[0]
        leaf = x509.load_der_x509_certificate(authority.certificate)
        try:
            eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        except x509.ExtensionNotFound as exc:
            raise CertificationUntrusted("missing timestamping key usage") from exc
        if not eku.critical or list(eku.value) != [ExtendedKeyUsageOID.TIME_STAMPING]:
            raise CertificationUntrusted("invalid timestamping extended key usage")
        tsa_name = info["tsa"]
        if tsa_name.native is not None:
            signer_cert = asn1_x509.Certificate.load(authority.certificate)
            subject_matches = (
                tsa_name.name == "directory_name"
                and tsa_name.chosen == signer_cert.subject
            )
            alternatives = signer_cert.subject_alt_name_value
            if not subject_matches and not any(
                alt.name == tsa_name.name
                and alt.chosen.untag().dump() == tsa_name.chosen.untag().dump()
                for alt in (alternatives or ())
            ):
                raise CertificationError("timestamp authority name mismatch")
        with TemporaryDirectory(dir=self.scratch) as tmp:
            folder = Path(tmp)
            args = self._path(folder, authority, ev.crls, when, True)
            # CMS CAdES verification binds the ESS signingCertificate attribute to
            # the verified TSA certificate, including for PQ-capable TSA keys.
            self._run(
                [
                    "cms",
                    "-verify",
                    "-cades",
                    "-binary",
                    "-inform",
                    "DER",
                    "-nointern",
                    "-purpose",
                    "timestampsign",
                    "-certfile",
                    "leaf.pem",
                    *args,
                ],
                ev.timestamp,
                folder,
            )
        return when
