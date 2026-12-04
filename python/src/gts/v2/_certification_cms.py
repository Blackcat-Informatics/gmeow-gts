# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Verify P11 CMS and RFC 3161 evidence against explicit offline authorities."""

from __future__ import annotations

import subprocess
from bisect import bisect_left
from calendar import timegm
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import wraps
from hashlib import sha512, shake_256
from pathlib import Path
from tempfile import TemporaryDirectory

from asn1crypto import algos, cms, core, crl, tsp  # type: ignore[import-untyped]
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from ._certification_wire import (
    MAX_CRLS,
    MAX_PAYLOAD,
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
_RSA = "1.2.840.113549.1.1.1"
_RSA_DIGEST = {
    "1.2.840.113549.1.1.11": "2.16.840.1.101.3.4.2.1",
    "1.2.840.113549.1.1.12": "2.16.840.1.101.3.4.2.2",
    "1.2.840.113549.1.1.13": _SHA512,
}
_NULL = b"\x05\x00"
type Infrastructure = frozenset[tuple[str, str]]

# The IERS dates below are the first UTC midnights after positive leaps.
# Store the preceding POSIX second as the anchor of each insertion.
# The initial offset on 1972-01-01 is a baseline. CGPM Resolution 5 (2026)
# establishes continuous UTC from 2027-05-20.
# https://www.bipm.org/en/cgpm-2026/resolution-5
# https://data.iana.org/time-zones/tzdb-2026f/leap-seconds.list
_LEAP_ANCHORS = tuple(
    datetime(year, month, 1, tzinfo=UTC) - timedelta(seconds=1)
    for year, month in (
        (1972, 7),
        (1973, 1),
        (1974, 1),
        (1975, 1),
        (1976, 1),
        (1977, 1),
        (1978, 1),
        (1979, 1),
        (1980, 1),
        (1981, 7),
        (1982, 7),
        (1983, 7),
        (1985, 7),
        (1988, 1),
        (1990, 1),
        (1991, 1),
        (1992, 7),
        (1993, 7),
        (1994, 7),
        (1996, 1),
        (1997, 7),
        (1999, 1),
        (2006, 1),
        (2009, 1),
        (2012, 7),
        (2015, 7),
        (2017, 1),
    )
)


class CertificationRevoked(CertificationUntrusted):
    """Authenticated new status revokes a leaf at its predecessor's time."""


@dataclass(frozen=True, order=True)
class CertificationTime:
    """A UTC instant at DER precision.

    During an insertion, `second` holds the preceding POSIX second and
    `leap_second` places the instant after all fractions of that second.
    """

    second: datetime
    leap_second: bool = field(default=False, kw_only=True)
    fraction: bytes = b""

    def __post_init__(self) -> None:
        if self.second.tzinfo is not UTC or self.second.microsecond:
            raise ValueError("certification time requires a whole UTC second")
        if self.fraction and (
            not self.fraction.isdigit() or self.fraction.endswith(b"0")
        ):
            raise ValueError("noncanonical certification time fraction")
        if self.leap_second and self.second not in _LEAP_ANCHORS:
            raise ValueError("no UTC leap second at this instant")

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
            seconds = int(fixed[12:14])
            second = datetime(
                int(fixed[:4]),
                int(fixed[4:6]),
                int(fixed[6:8]),
                int(fixed[8:10]),
                int(fixed[10:12]),
                59 if seconds == 60 else seconds,
                tzinfo=UTC,
            )
            return cls(second, fraction, leap_second=seconds == 60)
        except ValueError as exc:
            raise CertificationError("invalid RFC 3161 generation time") from exc

    def isoformat(self) -> str:
        date = self.second.replace(tzinfo=None).isoformat()
        if self.leap_second:
            date = date[:-2] + "60"
        digits = "." + self.fraction.decode("ascii") if self.fraction else ""
        return f"{date}{digits}+00:00"

    def _elapsed_whole_seconds(self, since: datetime) -> int:
        """Count whole UTC seconds from a CRL's whole-second issuance time."""
        delta = self.second - since
        insertions = bisect_left(_LEAP_ANCHORS, self.second) - bisect_left(
            _LEAP_ANCHORS, since
        )
        return delta.days * 86400 + delta.seconds + insertions + self.leap_second


@dataclass(frozen=True)
class Authority:
    """Exact DER leaf certificate and its externally trusted issuing CA."""

    certificate: bytes
    issuer: bytes
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    first_sequence: int | None = None
    last_sequence: int | None = None

    def __post_init__(self) -> None:
        if (self.valid_from is None) != (self.valid_until is None):
            raise ValueError("authority grant needs a complete time interval")
        if (self.first_sequence is None) != (self.last_sequence is None):
            raise ValueError("authority grant needs a complete sequence interval")
        if self.valid_from is None and self.first_sequence is None:
            raise ValueError(
                "authority grant needs a bounded sequence or time interval"
            )
        if self.first_sequence is not None and not (
            type(self.first_sequence) is int
            and type(self.last_sequence) is int
            and 1 <= self.first_sequence <= self.last_sequence < 1 << 64
        ):
            raise ValueError("invalid authority sequence interval")
        for bound in (self.valid_from, self.valid_until):
            if bound is not None and bound.utcoffset() is None:
                raise ValueError("authority grant time must include a time zone")
        if (
            self.valid_from is not None
            and self.valid_until is not None
            and self.valid_from > self.valid_until
        ):
            raise ValueError("authority grant ends before it begins")

    def require_grant(self, when: CertificationTime, sequence: int) -> None:
        if (
            self.first_sequence is not None
            and self.last_sequence is not None
            and not (self.first_sequence <= sequence <= self.last_sequence)
        ):
            raise CertificationUntrusted(
                "certificate outside authority sequence window"
            )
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
    aligned_crls: tuple[bytes, ...] = ()
    max_crl_age_seconds: int = 86400
    infrastructure_algorithms: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.archive, bytes)
            or len(self.archive) != 32
            or not 1 <= len(self.purpose.encode()) <= 255
            or type(self.policy) is not int
            or self.policy not in (1, 2)
            or not self.ml_signers
            or type(self.max_crl_age_seconds) is not int
            or not 0 <= self.max_crl_age_seconds < 1 << 64
            or not self.infrastructure_algorithms
        ):
            raise ValueError("invalid certification trust scope")
        if (
            len(self.aligned_crls) > MAX_CRLS
            or sum(map(len, self.aligned_crls)) > MAX_PAYLOAD
        ):
            raise CertificationRefusal("external CRL evidence exceeds capacity")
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


def _tlv(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 128:
        return bytes((tag, length)) + content
    width = (length.bit_length() + 7) // 8
    return bytes((tag, 128 + width)) + length.to_bytes(width, "big") + content


def _algorithm(oid: str, parameters: bytes = b"") -> bytes:
    return _tlv(0x30, core.ObjectIdentifier(oid).dump() + parameters)


def _canonical_cms(
    raw: bytes,
    sd,
    si,
    grant: Authority,
    content_oid: str,
    digest: bytes,
    algorithm: bytes,
) -> None:
    """Rebuild every outer byte from pinned certificates and signed fields."""
    leaf = asn1_x509.Certificate.load(grant.certificate, strict=True)
    sid = _tlv(0x30, leaf.issuer.dump() + core.Integer(leaf.serial_number).dump())
    one = core.Integer(1).dump()
    timestamp = content_oid == _TST
    attrs = si["signed_attrs"]
    names = [a["type"].native for a in attrs]
    required = {"content_type", "message_digest"}
    if timestamp:
        required.add("signing_certificate_v2")
    if (
        len(set(names)) != len(names)
        or not required
        <= set(names)
        <= (required | ({"signing_time"} if timestamp else set()))
        or any(len(a["values"]) != 1 for a in attrs)
    ):
        raise CertificationError("noncanonical CMS signed attributes")
    signer = _tlv(
        0x30,
        one + sid + digest + attrs.dump() + algorithm + _tlv(4, si["signature"].native),
    )
    encap = core.ObjectIdentifier(content_oid).dump()
    certs = [grant.certificate]
    version = one
    if timestamp:
        ess = next(
            a["values"][0]
            for a in attrs
            if a["type"].native == "signing_certificate_v2"
        )
        cert_id = _tlv(0x30, _algorithm(_SHA512) + _tlv(4, grant.fingerprint))
        if ess.dump() != _tlv(0x30, _tlv(0x30, cert_id)):
            raise CertificationError("invalid ESS signing certificate identity")
        certs.append(grant.issuer)
        version = core.Integer(3).dump()
        encap += _tlv(0xA0, _tlv(4, sd["encap_content_info"]["content"].contents))
    body = _tlv(
        0x30,
        version
        + _tlv(0x31, digest)
        + _tlv(0x30, encap)
        + _tlv(0xA0, b"".join(sorted(certs)))
        + _tlv(0x31, signer),
    )
    expected = _tlv(0x30, core.ObjectIdentifier(_SIGNED).dump() + _tlv(0xA0, body))
    if raw != expected:
        raise CertificationError("noncanonical CMS container or signer identity")


def _key_algorithm(der: bytes) -> str:
    spki = asn1_x509.Certificate.load(der, strict=True).public_key.dump()
    alg = algos.AlgorithmIdentifier.load(core.Sequence.load(spki)[0].dump())
    oid = alg["algorithm"].dotted
    if oid not in {_RSA, _ML87, _SLH}:
        raise CertificationRefusal("unsupported infrastructure public key algorithm")
    if alg.dump() != _algorithm(oid, _NULL if oid == _RSA else b""):
        raise CertificationError("noncanonical infrastructure key parameters")
    return oid


def _infra_signature(algorithm, inner, issuer_key: str, role: str) -> Infrastructure:
    oid = algorithm["algorithm"].dotted
    if issuer_key == _RSA and oid in _RSA_DIGEST:
        parameters = _NULL
        used = {(role + "_signature", oid), (role + "_digest", _RSA_DIGEST[oid])}
    elif oid == issuer_key and oid in {_ML87, _SLH}:
        parameters = b""
        used = {(role + "_signature", oid)}
    else:
        raise CertificationRefusal("unsupported infrastructure signature algorithm")
    expected = _algorithm(oid, parameters)
    if inner.dump() != expected or algorithm.dump() != expected:
        raise CertificationError("noncanonical infrastructure signature parameters")
    return frozenset(used)


def _allow(trust: CertificationTrust, usage: Infrastructure) -> None:
    if any(oid not in trust.infrastructure_algorithms for _, oid in usage):
        raise CertificationUntrusted("infrastructure algorithm lacks a grant")


def _names_issuer(
    status: x509.CertificateRevocationList, issuer: x509.Certificate
) -> bool:
    if status.issuer != issuer.subject:
        return False
    try:
        aki = status.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value
    except x509.ExtensionNotFound:
        return True
    if aki.key_identifier is not None:
        try:
            ski = issuer.extensions.get_extension_for_class(
                x509.SubjectKeyIdentifier
            ).value.digest
        except x509.ExtensionNotFound:
            return False
        if aki.key_identifier != ski:
            return False
    return aki.authority_cert_serial_number is None or (
        aki.authority_cert_serial_number == issuer.serial_number
        and x509.DirectoryName(issuer.issuer) in (aki.authority_cert_issuer or ())
    )


def _require_complete(status: x509.CertificateRevocationList) -> None:
    for ext in status.extensions:
        if isinstance(
            ext.value,
            x509.DeltaCRLIndicator | x509.IssuingDistributionPoint | x509.FreshestCRL,
        ) or (
            ext.critical
            and not isinstance(ext.value, x509.AuthorityKeyIdentifier | x509.CRLNumber)
        ):
            raise CertificationRefusal(
                "unsupported CRL distribution or critical extension"
            )


def _status_at(
    status: x509.CertificateRevocationList,
    leaf: x509.Certificate,
    when: CertificationTime,
    age: int,
    previous: CertificationTime | None,
) -> None:
    issued = CertificationTime.from_datetime(status.last_update_utc)
    until = status.next_update_utc
    if issued > when or until is None or when >= CertificationTime.from_datetime(until):
        raise CertificationUntrusted("CRL outside its validity interval")
    seconds = when._elapsed_whole_seconds(issued.second)
    if seconds > age or (seconds == age and when.fraction):
        raise CertificationUntrusted("CRL older than the permitted maximum")
    if previous is not None and issued <= previous:
        raise CertificationUntrusted("renewal CRL does not postdate predecessor")
    effective = None
    for entry in status:
        target = entry.serial_number == leaf.serial_number
        at = entry.revocation_date_utc
        if target and effective is not None:
            raise CertificationUntrusted("duplicate certificate serial number in CRL")
        for ext in entry.extensions:
            value = ext.value
            if isinstance(value, x509.InvalidityDate):
                at = min(at, value.invalidity_date_utc)
            elif isinstance(value, x509.CRLReason):
                if value.reason in (
                    x509.ReasonFlags.certificate_hold,
                    x509.ReasonFlags.remove_from_crl,
                ):
                    raise CertificationRefusal(
                        "unsupported certificate hold or release"
                    )
            elif isinstance(value, x509.CertificateIssuer) or ext.critical:
                raise CertificationRefusal(
                    "unsupported CRL entry scope or critical extension"
                )
        if target:
            effective = CertificationTime.from_datetime(at)
    if effective is not None and effective <= (previous or when):
        if previous is not None:
            raise CertificationRevoked(
                "successor CRL revokes predecessor authority at its generation time"
            )
        raise CertificationUntrusted("certificate revoked at verification time")
    if (
        previous is not None
        and effective is None
        and status.last_update_utc > leaf.not_valid_after_utc
    ):
        raise CertificationUntrusted("CRL issued after predecessor certificate expired")


def _pem_cert(der: bytes) -> bytes:
    return x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)


def _pki_errors[**P, T](method: Callable[P, T]) -> Callable[P, T]:
    """Translate lazy X.509 decoding failures at the provider boundary."""

    @wraps(method)
    def check(*args: P.args, **kwargs: P.kwargs) -> T:
        try:
            return method(*args, **kwargs)
        except x509.DuplicateExtension as exc:
            raise CertificationError("duplicate X.509 extension") from exc
        except (x509.UnsupportedGeneralNameType, UnsupportedAlgorithm) as exc:
            raise CertificationRefusal("unsupported X.509 name or algorithm") from exc

    return check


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
        if result.returncode or (
            args[0] == "crl" and b"verify OK" not in result.stderr.splitlines()
        ):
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

    @_pki_errors
    def _check_status(
        self,
        folder: Path,
        auth: Authority,
        crls: tuple[bytes, ...],
        trust: CertificationTrust,
        when: CertificationTime,
        previous: CertificationTime | None = None,
    ) -> Infrastructure:
        issuer = x509.load_der_x509_certificate(auth.issuer)
        leaf = x509.load_der_x509_certificate(auth.certificate)
        if leaf.issuer != issuer.subject:
            raise CertificationUntrusted(
                "certificate not directly issued by granted CA"
            )
        issuer_key = _key_algorithm(auth.issuer)
        try:
            constraints = issuer.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
            key_usage = issuer.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound as exc:
            raise CertificationUntrusted(
                "direct issuer lacks CA constraints or key usage"
            ) from exc
        if not (constraints.ca and key_usage.key_cert_sign and key_usage.crl_sign):
            raise CertificationUntrusted(
                "direct issuer cannot sign both certificates and CRLs"
            )
        (folder / "ca.pem").write_bytes(_pem_cert(auth.issuer))
        found = None
        for der in crls:
            _bounded_der(der)
            candidate = x509.load_der_x509_crl(der)
            if not _names_issuer(candidate, issuer):
                continue
            fields = crl.CertificateList.load(der, strict=True)
            algorithm = fields["signature_algorithm"]
            oid = algorithm["algorithm"].dotted
            if (oid in _RSA_DIGEST and issuer_key != _RSA) or (
                oid in {_ML87, _SLH} and oid != issuer_key
            ):
                continue
            observed = _infra_signature(
                algorithm, fields["tbs_cert_list"]["signature"], issuer_key, "crl"
            ) | {("issuer_key", issuer_key)}
            _allow(trust, observed)
            try:
                self._run(
                    [
                        "crl",
                        "-verify",
                        "-noout",
                        "-inform",
                        "DER",
                        "-no-CApath",
                        "-no-CAstore",
                        "-CAfile",
                        "ca.pem",
                    ],
                    der,
                    folder,
                    failure=CertificationUntrusted,
                )
            except CertificationUntrusted:
                # A different issuing key can have the same distinguished name.
                continue
            if found is not None:
                raise CertificationUntrusted("ambiguous CRL for direct issuer")
            found = candidate, observed
        if found is None:
            raise CertificationUntrusted("missing authenticated CRL for direct issuer")
        status, used = found
        _require_complete(status)
        if (
            not issuer.not_valid_before_utc
            <= status.last_update_utc
            <= issuer.not_valid_after_utc
        ):
            raise CertificationUntrusted(
                "CRL issued outside issuer certificate validity"
            )
        _status_at(status, leaf, when, trust.max_crl_age_seconds, previous)
        return used

    def _path(
        self,
        folder: Path,
        auth: Authority,
        crls: tuple[bytes, ...],
        when: CertificationTime,
        sequence: int,
        trust: CertificationTrust,
    ) -> tuple[list[str], Infrastructure]:
        auth.require_grant(when, sequence)
        leaf = x509.load_der_x509_certificate(auth.certificate)
        issuer = x509.load_der_x509_certificate(auth.issuer)
        # OpenSSL's -attime accepts only a POSIX second. Enforce the exact
        # instant for both pinned certificates before handing off the path.
        for certificate in (leaf, issuer):
            if not (
                CertificationTime.from_datetime(certificate.not_valid_before_utc)
                <= when
                <= CertificationTime.from_datetime(certificate.not_valid_after_utc)
            ):
                raise CertificationUntrusted(
                    "certificate outside its validity interval"
                )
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
        fields = asn1_x509.Certificate.load(auth.certificate, strict=True)
        used = _infra_signature(
            fields["signature_algorithm"],
            fields["tbs_certificate"]["signature"],
            _key_algorithm(auth.issuer),
            "certificate",
        )
        _allow(trust, used)
        used |= self._check_status(folder, auth, crls, trust, when)
        (folder / "leaf.pem").write_bytes(_pem_cert(auth.certificate))
        args = [
            "-CAfile",
            "ca.pem",
            "-no-CApath",
            "-no-CAstore",
            "-partial_chain",
            "-attime",
            str(timegm(when.second.utctimetuple())),
        ]
        self._run(
            ["verify", "-purpose", "any", *args, "leaf.pem"],
            b"",
            folder,
            failure=CertificationUntrusted,
        )
        return args, used

    def predecessor(
        self,
        trust: CertificationTrust,
        previous_signers: tuple[bytes, ...],
        previous_time: CertificationTime,
        crls: tuple[bytes, ...],
        when: CertificationTime,
    ) -> Infrastructure:
        if len(previous_signers) != 3:
            raise CertificationError("invalid predecessor authority list")
        used: Infrastructure = frozenset()
        failure: ValueError | None = None
        with TemporaryDirectory(dir=self.scratch) as tmp:
            for pin, grants in zip(
                previous_signers,
                (trust.ml_signers, trust.hash_signers, trust.time_authorities),
                strict=True,
            ):
                grant = next((g for g in grants if g.fingerprint == pin), None)
                try:
                    if grant is None:
                        raise CertificationUntrusted(
                            "predecessor authority unavailable"
                        )
                    used |= self._check_status(
                        Path(tmp), grant, crls, trust, when, previous_time
                    )
                except CertificationRevoked:
                    raise
                except ValueError as error:
                    # An inconclusive status cannot hide affirmative revocation
                    # evidence for another predecessor authority.
                    if failure is None:
                        failure = error
        if failure is not None:
            raise failure
        return used

    @_pki_errors
    def signer(
        self,
        raw: bytes,
        role: int,
        statement: Statement,
        subject: bytes,
        trust: CertificationTrust,
        crls: tuple[bytes, ...],
        when: CertificationTime,
    ) -> Infrastructure:
        sd, si, attrs = _signed(raw, _DATA, detached=True)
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
        expected_oid = _ML87 if role == 1 else _SLH
        if _key_algorithm(grant.certificate) != expected_oid:
            raise CertificationError("certificate key is outside the signature suite")
        _canonical_cms(
            raw,
            sd,
            si,
            grant,
            _DATA,
            _algorithm(_SHAKE if shake else _SHA512),
            _algorithm(expected_oid),
        )
        if statement.policy == 1 and crls:
            raise CertificationError("aligned certification carries unsigned CRLs")
        status = trust.aligned_crls if statement.policy == 1 else crls
        with TemporaryDirectory(dir=self.scratch) as tmp:
            folder = Path(tmp)
            args, used = self._path(
                folder, grant, status, when, statement.sequence, trust
            )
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

        return used

    @_pki_errors
    def timestamp(
        self,
        ev: Evidence,
        trust: CertificationTrust,
        verification_time: datetime,
        sequence: int,
    ) -> tuple[CertificationTime, bytes, Infrastructure]:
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
            or imprint["hash_algorithm"].dump() != _algorithm(_SHA512, _NULL)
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
            tsa_key = _key_algorithm(authority.certificate)
            digest_oid = si["digest_algorithm"]["algorithm"].dotted
            if tsa_key == _RSA and digest_oid in _RSA_DIGEST.values():
                digest_alg = _algorithm(digest_oid, _NULL)
                signature_alg = _algorithm(tsa_key, _NULL)
            elif tsa_key in (_ML87, _SLH) and (
                digest_oid == _SHA512 or tsa_key == _ML87 and digest_oid == _SHAKE
            ):
                digest_alg = _algorithm(digest_oid)
                signature_alg = _algorithm(tsa_key)
            else:
                raise CertificationRefusal(
                    "unsupported timestamp signature or digest algorithm"
                )
            tsa_usage = frozenset(
                {
                    ("tsa_key", tsa_key),
                    ("tsa_signature", tsa_key),
                    ("tsa_digest", digest_oid),
                }
            )
            _allow(trust, tsa_usage)
            _canonical_cms(
                ev.timestamp, sd, si, authority, _TST, digest_alg, signature_alg
            )
            args, used = self._path(folder, authority, ev.crls, when, sequence, trust)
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
        return when, authority.fingerprint, used | tsa_usage
