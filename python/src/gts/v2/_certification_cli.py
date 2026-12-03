# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Command-line verification with independently supplied P11 grants."""

import argparse
import json
import sys
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from ._certification_cms import Authority, CertificationTrust, OpenSSLVerification
from ._certification_wire import MAX_CRLS, MAX_PAYLOAD, ArchiveHead
from .certification import verify_certifications


def certify_parser(commands: argparse._SubParsersAction) -> None:
    command = commands.add_parser(
        "verify-certification", help="verify a complete exact-byte certification"
    )
    command.add_argument("source", help="candidate file or - for standard input")
    command.add_argument("--archive", required=True, help="32-byte archive ID in hex")
    command.add_argument("--purpose", required=True)
    command.add_argument("--policy", choices=("aligned", "archival"), required=True)
    for role in ("ml-signer", "hash-signer", "tsa"):
        command.add_argument(
            f"--{role}",
            nargs=4,
            action="append",
            required=role == "ml-signer",
            default=[],
            metavar=("LEAF_DER", "ISSUER_DER", "FROM", "UNTIL"),
            help="leaf, issuer and inclusive bounds (sequences or ISO times)",
        )
    command.add_argument(
        "--timestamp-policy", action="append", default=[], metavar="OID"
    )
    command.add_argument(
        "--infrastructure-algorithm",
        action="append",
        required=True,
        metavar="OID",
        help="allowed issuer, revocation or timestamp algorithm; repeat for each OID",
    )
    command.add_argument(
        "--max-crl-age-seconds",
        type=int,
        default=86400,
        help="maximum age of a CRL at the time being verified (default 86400 seconds)",
    )
    command.add_argument(
        "--crl",
        type=Path,
        action="append",
        default=[],
        metavar="CRL_DER",
        help="independent current CRL for the aligned policy",
    )
    command.add_argument(
        "--checkpoint", type=Path, help="trusted JSON head from an earlier verification"
    )
    command.add_argument("--verification-time", type=datetime.fromisoformat)


def _grants(rows: list[list[str]]) -> tuple[Authority, ...]:
    grants = []
    for leaf, issuer, start, end in rows:
        certs = Path(leaf).read_bytes(), Path(issuer).read_bytes()
        if start.isdecimal() and end.isdecimal():
            grant = Authority(*certs, first_sequence=int(start), last_sequence=int(end))
        else:
            grant = Authority(
                *certs,
                valid_from=datetime.fromisoformat(start),
                valid_until=datetime.fromisoformat(end),
            )
        grants.append(grant)
    return tuple(grants)


def _crls(paths: list[Path]) -> tuple[bytes, ...]:
    if len(paths) > MAX_CRLS:
        raise ValueError("too many external CRLs")
    remaining = MAX_PAYLOAD
    records = []
    for path in paths:
        with path.open("rb") as source:
            record = source.read(remaining + 1)
        remaining -= len(record)
        if remaining < 0:
            raise ValueError("external CRL evidence size limit")
        records.append(record)
    return tuple(records)


def verify_cli(args: argparse.Namespace) -> int:
    """Return success only if the verified head covers the candidate file."""
    try:
        trust = CertificationTrust(
            bytes.fromhex(args.archive),
            args.purpose,
            1 if args.policy == "aligned" else 2,
            _grants(args.ml_signer),
            _grants(args.hash_signer),
            _grants(args.tsa),
            frozenset(args.timestamp_policy),
            max_crl_age_seconds=args.max_crl_age_seconds,
            aligned_crls=_crls(args.crl),
            infrastructure_algorithms=frozenset(args.infrastructure_algorithm),
        )
        checkpoint = None
        if args.checkpoint:
            row = json.loads(args.checkpoint.read_bytes())
            checkpoint = ArchiveHead(
                row["sequence"],
                row["offset"],
                row["length"],
                bytes.fromhex(row["sha512"]),
                bytes.fromhex(row["sha3_512"]),
            )
        stream = (
            nullcontext(sys.stdin.buffer)
            if args.source == "-"
            else Path(args.source).open("rb")
        )
        with stream as source, TemporaryDirectory() as scratch:
            result = verify_certifications(
                source,
                trust,
                OpenSSLVerification(Path(scratch)),
                checkpoint=checkpoint,
                verification_time=args.verification_time,
            )
        head = result.head
        print(
            json.dumps(
                {
                    "status": result.status,
                    "head": None
                    if head is None
                    else {
                        "sequence": head.sequence,
                        "offset": head.offset,
                        "length": head.length,
                        "sha512": head.sha512.hex(),
                        "sha3_512": head.sha3_512.hex(),
                    },
                    "hashes": result.hashes,
                    "signers": result.signers,
                    "checkpoint_relation": result.checkpoint_relation,
                    "infrastructure_algorithms": result.infrastructure_algorithms,
                    "authority_fingerprints": [
                        pin.hex() for pin in result.authority_fingerprints
                    ],
                    "time": result.time.isoformat() if result.time else None,
                    "reason": result.reason,
                }
            )
        )
        return 0 if result.status == "certified" else 1
    except (OSError, ValueError, TypeError, KeyError) as error:
        print(f"gts v2 verify-certification: {error}", file=sys.stderr)
        return 2
