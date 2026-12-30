#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Make the P11 evidence that the Blood tests read.

The conformance corpus uses one RSA issuer with SHA-512 and RSA timestamps with SHA-256. This
program makes certificates, revocation lists, statement signatures and timestamp tokens for the
other algorithms of the P11 section 3 table. OpenSSL makes the keys and the signatures and then
checks each result. The Python reference engine frames the carriers. Blood takes no part.

Run it in the environment of the Python engine, with OpenSSL 3.5 or later on the path:

    python make_evidence.py WORK_DIRECTORY

Each run makes new keys, so every file changes. The keys stay in WORK_DIRECTORY. Delete them.
"""

import hashlib
import json
import pathlib
import subprocess
import sys

from gts.v2 import _certification_wire as wire

HERE = pathlib.Path(__file__).resolve().parent
WORK = pathlib.Path(sys.argv[1])
WORK.mkdir(parents=True, exist_ok=True)
DIGESTS = {"sha256": 1, "sha384": 2, "sha512": 3, "shake256": 12}
POLICY = "2b0601040181fd5901"
FIRST, SECOND = "20260601120000Z", "20260620120000.25Z"


def run(*args, data=None):
    done = subprocess.run(["openssl", *map(str, args)], input=data, capture_output=True)
    if done.returncode:
        raise SystemExit(f"openssl {args}: {done.stderr.decode()}")
    return done.stdout


def der(tag, *parts):
    body = b"".join(parts)
    size = len(body)
    if size < 128:
        return bytes([tag, size]) + body
    count = (size.bit_length() + 7) // 8
    return bytes([tag, 128 + count]) + size.to_bytes(count, "big") + body


def seq(*parts):
    return der(0x30, *parts)


def set_of(*parts):
    return der(0x31, *sorted(parts))


def oid(content):
    return der(6, bytes.fromhex(content))


def number(value):
    return der(2, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def digest(name, data):
    if name == "shake256":
        return hashlib.shake_256(data).digest(64)
    return hashlib.new(name, data).digest()


def digest_id(name, null):
    return seq(oid(f"6086480165030402{DIGESTS[name]:02x}"), b"\x05\x00" if null else b"")


def calendar(text):
    """UTCTime through 2049, then GeneralizedTime."""
    return der(0x18, text.encode()) if text >= "2050" else der(0x17, text[2:].encode())


RSA_KEY = seq(oid("2a864886f70d010101"), b"\x05\x00")
PURE = {"ML-DSA-87": seq(oid("608648016503040313")), "SLH-DSA-SHA2-256s": seq(oid("608648016503040318"))}
BASIC, USAGE, PURPOSE = "551d13", "551d0f", "551d25"


def extension(name, value, critical=False):
    return seq(oid(name), b"\x01\x01\xff" if critical else b"", der(4, value))


class Key:
    """One key pair, with its certificate once an issuer has signed it."""

    def __init__(self, name, kind):
        self.name, self.kind, self.path = name, kind, WORK / f"{name}.key"
        options = ("RSA", "-pkeyopt", "rsa_keygen_bits:2048") if kind == "RSA" else (kind,)
        run("genpkey", "-algorithm", *options, "-out", self.path)
        self.public = run("pkey", "-in", self.path, "-pubout", "-outform", "DER")
        self.subject = seq(set_of(seq(oid("550403"), der(12, f"P11 evidence {name}".encode()))))
        self.identity = hashlib.sha1(self.public).digest()

    def sign(self, data, hashed):
        if self.kind == "RSA":
            return run("dgst", f"-{hashed}", "-sign", self.path, data=data)
        path = WORK / "message"
        path.write_bytes(data)
        return run("pkeyutl", "-sign", "-rawin", "-inkey", self.path, "-in", path)

    def algorithm(self, hashed):
        if self.kind != "RSA":
            return PURE[self.kind]
        return seq(oid(f"2a864886f70d0101{DIGESTS[hashed] + 10:02x}"), b"\x05\x00")

    def signed(self, body, hashed):
        return seq(body, self.algorithm(hashed), der(3, b"\0", self.sign(body, hashed)))

    def certify(self, issuer, hashed, serial, role):
        rows = [
            extension(BASIC, seq(b"\x01\x01\xff") if role == "issuer" else seq(), True),
            extension(USAGE, b"\x03\x02\x01\x06" if role == "issuer" else b"\x03\x02\x07\x80", True),
        ]
        if role == "tsa":
            rows.append(extension(PURPOSE, seq(oid("2b06010505070308")), True))
        rows.append(extension("551d0e", der(4, self.identity)))
        rows.append(extension("551d23", seq(der(0x80, issuer.identity))))
        body = seq(
            der(0xA0, number(2)), number(serial), issuer.algorithm(hashed), issuer.subject,
            seq(calendar("20260101000000Z"), calendar("20601231235959Z" if role == "issuer" else "20271231235959Z")),
            self.subject, self.public, der(0xA3, seq(*rows)),
        )
        self.serial, self.issuer = number(serial), issuer
        self.cert = issuer.signed(body, hashed)
        save(f"{self.name}.der", self.cert)
        return self

    def revocation(self, hashed, issued, following, count, *entries):
        rows = [seq(serial, calendar(when), *more) for serial, when, *more in entries]
        body = seq(
            number(1), self.algorithm(hashed), self.subject, calendar(issued), calendar(following),
            seq(*rows) if rows else b"",
            der(0xA0, seq(extension("551d23", seq(der(0x80, self.identity))), extension("551d14", number(count)))),
        )
        return self.signed(body, hashed)


def save(name, data):
    (HERE / name).write_bytes(data)
    return data


def identity(leaf):
    return seq(leaf.issuer.subject, leaf.serial)


def attribute(name, *values):
    return seq(oid(name), set_of(*values))


def detached(leaf, statement, hashed):
    attributes = [
        attribute("2a864886f70d010903", oid("2a864886f70d010701")),
        attribute("2a864886f70d010904", der(4, digest(hashed, statement))),
    ]
    signature = leaf.sign(set_of(*attributes), hashed)
    info = seq(number(1), identity(leaf), digest_id(hashed, False), der(0xA0, *sorted(attributes)),
               PURE[leaf.kind], der(4, signature))
    body = seq(number(1), set_of(digest_id(hashed, False)), seq(oid("2a864886f70d010701")),
               der(0xA0, leaf.cert), set_of(info))
    return seq(oid("2a864886f70d010702"), der(0xA0, body))


def token(leaf, hashed, imprint, when, **change):
    """A timestamp token. Each `change` replaces one part, before the signature is made."""
    rsa = leaf.kind == "RSA"
    known = change.get("parameters", rsa)
    info = seq(
        number(1), oid(change.get("policy", POLICY)),
        seq(digest_id("sha512", change.get("imprint_null", True)), der(4, imprint)),
        number(7), der(0x18, when.encode()), change.get("options", b""),
    )
    binding = seq(
        change.get("ess_digest", digest_id("sha512", change.get("ess_null", False))),
        der(4, change.get("ess_hash", hashlib.sha512(leaf.cert).digest())), change.get("ess_serial", b""),
    )
    kind = oid(change.get("content", "2a864886f70d0109100104"))
    attributes = {
        "content": attribute("2a864886f70d010903", kind),
        "digest": attribute("2a864886f70d010904", der(4, digest(hashed, info))),
        "binding": attribute("2a864886f70d010910022f", seq(
            seq(binding, *([binding] if change.get("ess_twice") else [])), change.get("ess_policies", b""))),
        **change.get("attributes", {}),
    }
    chosen = [value for value in attributes.values() if value]
    signature = leaf.sign(set_of(*chosen), hashed)
    named = digest_id(hashed, known)
    info_rows = [number(1), identity(leaf), change.get("signer_digest", named), der(0xA0, *sorted(chosen)),
                 change.get("signature_id", RSA_KEY if rsa else PURE[leaf.kind]), der(4, signature),
                 change.get("unsigned", b"")]
    certificates = change.get("certificates", sorted([leaf.cert, leaf.issuer.cert]))
    body = seq(number(change.get("version", 3)), set_of(named), seq(kind, der(0xA0, der(4, info))),
               der(0xA0, *certificates), set_of(seq(*info_rows)))
    return seq(oid("2a864886f70d010702"), der(0xA0, body))


def check_token(raw, leaf, data):
    """Let OpenSSL verify the token against the pinned issuer."""
    (WORK / "tst").write_bytes(raw)
    (WORK / "data").write_bytes(data)
    (WORK / "ca.pem").write_bytes(run("x509", "-inform", "DER", data=leaf.issuer.cert))
    run("ts", "-verify", "-data", WORK / "data", "-in", WORK / "tst", "-token_in", "-CAfile", WORK / "ca.pem",
        "-partial_chain", "-attime", "1782000000")


def main():
    root = Key("root", "RSA")
    root.cert = b""
    ca = {
        "ml": Key("ca-ml", "ML-DSA-87").certify(root, "sha512", 1, "issuer"),
        "slh": Key("ca-slh", "SLH-DSA-SHA2-256s").certify(root, "sha512", 2, "issuer"),
        "sha384": Key("ca-sha384", "RSA").certify(root, "sha512", 3, "issuer"),
        "sha256": Key("ca-sha256", "RSA").certify(root, "sha512", 4, "issuer"),
    }
    ml = [Key("ml-1", "ML-DSA-87").certify(ca["ml"], None, 11, "signer"),
          Key("ml-2", "ML-DSA-87").certify(ca["sha256"], "sha256", 12, "signer")]
    slh = Key("slh-1", "SLH-DSA-SHA2-256s").certify(ca["sha384"], "sha384", 13, "signer")
    stamp = {
        "ml-slh": Key("tsa-ml-slh", "ML-DSA-87").certify(ca["slh"], None, 21, "tsa"),
        "rsa": Key("tsa-rsa", "RSA").certify(ca["sha256"], "sha256", 22, "tsa"),
        "ml": Key("tsa-ml", "ML-DSA-87").certify(ca["sha256"], "sha256", 23, "tsa"),
        "slh": Key("tsa-slh", "SLH-DSA-SHA2-256s").certify(ca["sha256"], "sha256", 24, "tsa"),
    }

    source = (HERE / "source.gts").read_bytes()

    def lists(issued, following, count, changed=None):
        entries = changed or {}
        made = {}
        for name, hashed in (("ml", None), ("slh", None), ("sha384", "sha384"), ("sha256", "sha256")):
            made[name] = ca[name].revocation(hashed, issued, following, count, *entries.get(name, []))
        return made

    def statement(sequence, previous, prefix, leaf):
        return wire.Statement(
            2, b"\x5a" * 32, "blood evidence", sequence, previous, len(prefix),
            (hashlib.sha512(prefix).digest(), hashlib.sha3_512(prefix).digest()),
            (hashlib.sha512(leaf.cert).digest(), hashlib.sha512(slh.cert).digest()),
        ).encode()

    def subject(text, signatures, revocations):
        return wire.Evidence(text, signatures, None, revocations).timestamp_subject()

    # The first link has another issuer for each role: ML-DSA-87, RSA with SHA-384 and SLH-DSA.
    first = save("statement-1.bin", statement(1, None, source, ml[0]))
    signatures = (save("ml-1.cms", detached(ml[0], first, "shake256")), save("slh-1.cms", detached(slh, first, "sha512")))
    status = lists("20260601110000Z", "20260701110000Z", 1)
    carried = tuple(save(f"{name}-1.crl", status[name]) for name in ("ml", "sha384", "slh"))
    data = subject(first, signatures, carried)
    raw = save("token-1.tst", token(stamp["ml-slh"], "shake256", hashlib.sha512(data).digest(), FIRST))
    frame, commit = wire.carrier(wire.Evidence(first, signatures, raw, carried).encode())
    head = wire.head(1, len(source), frame, commit)
    prefix = source + wire.HEADER + frame + commit

    # The renewal takes its new signer and its timestamp authority from one RSA/SHA-256 issuer.
    # It lists the first signer as revoked after the first timestamp, which leaves that link valid.
    second = save("statement-2.bin", statement(2, head, prefix, ml[1]))
    signatures = (save("ml-2.cms", detached(ml[1], second, "shake256")), save("slh-2.cms", detached(slh, second, "sha512")))
    late = {"ml": [(ml[0].serial, "20260610120000Z")]}
    status = lists("20260620110000Z", "20260720110000Z", 2, late)
    for name, value in status.items():
        save(f"{name}-2.crl", value)
    invalidity = seq(extension("551d18", der(0x18, b"20260530120000Z")))
    status["ml-early"] = save("ml-2-early.crl", lists("20260620110000Z", "20260720110000Z", 2, {
        "ml": [(ml[0].serial, "20260619120000Z", invalidity)]})["ml"])
    status["sha256-other"] = save("sha256-2-other.crl", ca["sha256"].revocation(
        "sha256", "20260620100000Z", "20260720110000Z", 3))
    options = seq(number(1), der(0x80, b"\x01\xf4"), der(0x81, b"\x09")) + b"\x01\x01\xff" + number(1 << 63)
    options += der(0xA0, der(0xA4, stamp["rsa"].subject))
    renewals = {
        "2": ("sha256", "sha384", "ml", "slh"),
        "2-missing": ("sha256", "sha384", "slh"),
        "2-early": ("sha256", "sha384", "ml-early", "slh"),
        "2-twice": ("sha256", "sha256-other", "sha384", "ml", "slh"),
    }
    for name, chosen in renewals.items():
        data = subject(second, signatures, tuple(status[x] for x in chosen))
        raw = token(stamp["rsa"], "sha384", hashlib.sha512(data).digest(), SECOND, options=options)
        check_token(raw, stamp["rsa"], data)
        save(f"token-{name}.tst", raw)

    # Single tokens for the remaining rows of the table.
    data = b"P11 timestamp evidence"
    imprint = hashlib.sha512(data).digest()
    for name, leaf, hashed in (("rsa-sha512", "rsa", "sha512"), ("rsa-sha256", "rsa", "sha256"),
                               ("ml-sha512", "ml", "sha512"), ("slh-sha512", "slh", "sha512")):
        raw = token(stamp[leaf], hashed, imprint, FIRST)
        if leaf == "rsa":
            check_token(raw, stamp[leaf], data)
        save(f"token-{name}.tst", raw)

    # Each of these tokens carries a valid signature over its own bytes and breaks one rule.
    leaf = stamp["rsa"]
    signing = "2a864886f70d010905"
    ess = "2a864886f70d010910022f"
    moment = der(0x17, b"260601120000Z")
    refused = {
        "version-one": {"version": 1},
        "issuer-certificate-absent": {"certificates": [leaf.cert]},
        "third-certificate": {"certificates": sorted([leaf.cert, leaf.issuer.cert, slh.cert])},
        "certificates-out-of-order": {"certificates": sorted([leaf.cert, leaf.issuer.cert], reverse=True)},
        "content-is-data": {"content": "2a864886f70d010701"},
        "imprint-without-null": {"imprint_null": False},
        "digest-without-null": {"parameters": False},
        "signer-digest-differs": {"signer_digest": digest_id("sha512", True)},
        "combined-signature-identifier": {"signature_id": leaf.algorithm("sha384")},
        "unsigned-attribute": {"unsigned": der(0xA1, attribute(signing, moment))},
        "content-type-absent": {"attributes": {"content": None}},
        "message-digest-absent": {"attributes": {"digest": None}},
        "binding-absent": {"attributes": {"binding": None}},
        "signing-time-with-two-values": {"attributes": {"time": attribute(signing, moment, der(0x17, b"260601120001Z"))}},
        "signing-time-twice": {"attributes": {"time": attribute(signing, moment), "again": attribute(signing, moment)}},
        "unknown-attribute": {"attributes": {"other": attribute("2a864886f70d01090f", seq())}},
        "first-binding-version": {"attributes": {"other": attribute(
            "2a864886f70d010910020c", seq(seq(seq(der(4, hashlib.sha1(leaf.cert).digest())))))}},
        "binding-with-two-certificates": {"ess_twice": True},
        "binding-with-default-digest": {"ess_digest": b"", "ess_hash": hashlib.sha256(leaf.cert).digest()},
        "binding-digest-with-null": {"ess_null": True},
        "binding-names-another-leaf": {"ess_hash": hashlib.sha512(slh.cert).digest()},
        "binding-with-issuer-serial": {"ess_serial": seq(seq(der(0xA4, leaf.issuer.subject)), leaf.serial)},
        "binding-with-policies": {"ess_policies": seq(seq(oid(POLICY)))},
        "another-policy": {"policy": "2b0601040181fd5902"},
        "ordering-false": {"options": b"\x01\x01\x00"},
        "accuracy-of-zero-milliseconds": {"options": seq(der(0x80, b"\0"))},
        "accuracy-of-1000-milliseconds": {"options": seq(der(0x80, b"\x03\xe8"))},
        "critical-extension": {"options": der(0xA1, extension("2b0601040181fd5903", b"\x05\x00", True))},
        "another-authority-name": {"options": der(0xA0, der(0xA4, slh.subject))},
    }
    permitted = {
        "signing-time": {"attributes": {"time": attribute(signing, moment)}},
        "noncritical-extension": {"options": der(0xA1, extension("2b0601040181fd5903", b"\x05\x00"))},
        "seconds-only-accuracy": {"options": seq(number(1))},
    }
    rows = []
    for accepted, group in ((True, permitted), (False, refused)):
        for name, change in group.items():
            raw = token(leaf, "sha384", imprint, FIRST, **change)
            rows.append({"name": name, "accepted": accepted, "tst": raw.hex()})
    for name, when in (("fraction-ends-in-zero", "20260601120000.50Z"), ("fraction-is-empty", "20260601120000.Z"),
                       ("local-time", "20260601120000"), ("no-seconds", "202606011200Z")):
        rows.append({"name": name, "accepted": False, "tst": token(leaf, "sha384", imprint, when).hex()})
    raw = token(stamp["ml"], "sha256", imprint, FIRST)
    rows.append({"name": "ml-dsa-with-sha256", "accepted": False, "leaf": "tsa-ml", "tst": raw.hex()})
    raw = token(stamp["ml"], "sha512", imprint, FIRST, parameters=True)
    rows.append({"name": "ml-dsa-digest-with-null", "accepted": False, "leaf": "tsa-ml", "tst": raw.hex()})
    (HERE / "tokens.json").write_text(json.dumps({"imprint": imprint.hex(), "tokens": rows}, indent=1) + "\n")


main()
