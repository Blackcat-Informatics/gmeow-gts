# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Build the P7 secure-acceptance conformance cases from existing read vectors."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path

import cbor2
from blake3 import blake3

from gts.v2 import (
    SecureAcceptancePolicy,
    encode_secure_acceptance,
    secure_acceptance_checkpoint,
)
from gts.v2.reader import read_wire
from gts.v2.secure_acceptance import _evaluate_secure_observation, _SecureObservation

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "vectors" / "v2"
OUTPUT = VECTORS / "P7" / "secure-acceptance.json"

KEY_A = bytes.fromhex(
    "03ea0025b1cbede566170a260b343bf295214555cd3cbcfbc369f5cb32857d27"
)
KEY_B = bytes.fromhex(
    "0b79463c662fe28d890dfbe7b32d86575c87ea6caa17891d3b37cbbffc3b905c"
)
KEY_PUBLIC = bytes.fromhex(
    "1290d295d2fef28b2ff25bc0eff89458de9896310a29775d72c03ca9126625e5"
)


@dataclass(frozen=True)
class Source:
    part: str
    name: str
    label: str = ""

    def load(self) -> tuple[bytes, list[object], str]:
        descriptor = json.loads((VECTORS / self.part / f"{self.name}.json").read_text())
        case = next(
            item for item in descriptor["cases"] if item.get("label", "") == self.label
        )
        relative = f"../{self.part}/{case['input_file']}"
        data = (VECTORS / self.part / case["input_file"]).read_bytes()
        read_result = cbor2.loads(bytes.fromhex(case["read_result"]))
        return data, read_result, relative


def _counted_positions(
    data: bytes, read_result: list[object]
) -> tuple[tuple[int, ...], ...]:
    capacity = read_result[3]
    if not isinstance(capacity, list):
        raise ValueError("source read_result has no capacity record")
    wire = read_wire(
        data,
        items_per_read=capacity[5],
        stored_bytes_per_frame=capacity[0],
        decoded_bytes_per_frame=capacity[1],
        decoded_bytes_per_read=capacity[4],
        first_and_second=read_result[0] == 2,
    )
    result: list[tuple[int, ...]] = []
    for segment in wire.segments:
        ordinary_position = 0
        counted: list[int] = []
        for frame in segment.frames:
            if frame.transparent or frame.link.effective_identifier is None:
                continue
            if frame.frame_type != 15:
                counted.append(ordinary_position)
            ordinary_position += 1
        result.append(tuple(counted))
    return tuple(result)


def _case(
    label: str,
    source: Source,
    policy: SecureAcceptancePolicy,
    note: str,
    *,
    checkpoint_source: Source | None = None,
    stream_end: bool | None = None,
    observation_source: Source | None = None,
) -> dict[str, object]:
    data, read_result, input_file = source.load()
    observed_data = data
    observation_file = input_file
    if observation_source is not None:
        observed_data, read_result, observation_file = observation_source.load()
        if len(observed_data) != len(data):
            raise ValueError("substitution case requires equal-length inputs")
    checkpoint_data, _, checkpoint_file = (checkpoint_source or source).load()
    checkpoint = secure_acceptance_checkpoint(checkpoint_data, policy)
    observed_digest = blake3(observed_data).digest()
    capacity_record = read_result[3]
    if not isinstance(capacity_record, list) or not isinstance(capacity_record[9], int):
        raise ValueError("source read_result has no access enumeration")

    result = _evaluate_secure_observation(
        data,
        _SecureObservation(
            input_length=len(observed_data),
            input_digest=observed_digest,
            access=capacity_record[9],
            end=True if stream_end is None else stream_end,
            file_result=read_result[6],
            counted_positions=_counted_positions(observed_data, read_result),
        ),
        policy,
        checkpoint,
    )
    case: dict[str, object] = {
        "label": label,
        "input_file": input_file,
        "read_result": cbor2.dumps(read_result, canonical=True).hex(),
        "policy": {
            "version": 1,
            "required_key_ids": [value.hex() for value in policy.required_key_ids],
            "acceptable_algorithms": list(policy.acceptable_algorithms),
            "frame_scope": 1,
            "sealed_content": 1,
            "tail": 1,
            "checkpoint_kind": 1,
        },
        "checkpoint": checkpoint.hex(),
        "observed_length": len(observed_data),
        "observed_digest": observed_digest.hex(),
        "acceptance_result": cbor2.dumps(
            encode_secure_acceptance(result), canonical=True
        ).hex(),
        "note": note,
    }
    if checkpoint_source is not None:
        case["checkpoint_file"] = checkpoint_file
    if observation_source is not None:
        case["observation_result_file"] = observation_file
    if stream_end is not None:
        case["stream_end"] = stream_end
    return case


def build() -> dict[str, object]:
    two = Source("P6", "cosign-remove-signature", "two-signatures")
    removed = Source("P6", "cosign-remove-signature", "second-removed")
    later = Source("P6", "cosign-append-commit")
    tail = Source("P6", "auth-tail")
    suppress = Source("P3", "suppress-unauthenticated")
    sealed = Source("P8", "p8-audiences", "public")
    untrusted = Source("P6", "key-held-not-trusted")
    forward = Source("P7", "stream-forward-and-whole", "forward")
    empty = Source("P7", "read__empty")
    unfolded = Source("P3", "suppress-not-folded")
    same_length_other = Source("P1", "identifier-ill-typed-identity-well-typed")
    return {
        "name": "secure-acceptance",
        "status": "built and matches",
        "note": (
            "P7 section 8 strict acceptance keeps integrity, cryptographic "
            "validity, deployment trust, visibility, sealed content and the "
            "external exact-byte checkpoint as separate dimensions"
        ),
        "section": "P7 section 8",
        "cases": [
            _case(
                "accepted-two-signers",
                two,
                SecureAcceptancePolicy((KEY_A, KEY_B), (1,)),
                "both required signers cover every committed counted frame",
            ),
            _case(
                "required-cosignature-stripped",
                removed,
                SecureAcceptancePolicy((KEY_A, KEY_B), (1,)),
                "the exact stripped object matches its checkpoint but one required "
                "signer is absent",
            ),
            _case(
                "valid-earlier-object",
                two,
                SecureAcceptancePolicy((KEY_A, KEY_B), (1,)),
                "the earlier object remains intact and trusted but differs from the "
                "later object's checkpoint",
                checkpoint_source=later,
            ),
            _case(
                "suffix-after-authenticated-commit",
                tail,
                SecureAcceptancePolicy((KEY_B,), (1,)),
                "an ordinary frame after the authenticated commit is an uncommitted "
                "tail",
            ),
            _case(
                "unauthenticated-suppression",
                suppress,
                SecureAcceptancePolicy((KEY_B,), (1,)),
                "complete visibility with a nonzero unauthenticated suppression count "
                "is rejected",
            ),
            _case(
                "unopened-sealed-content",
                sealed,
                SecureAcceptancePolicy((KEY_PUBLIC,), (1,)),
                "the strict policy rejects unopened sealed content and reports that "
                "dimension",
            ),
            _case(
                "algorithm-not-acceptable",
                two,
                SecureAcceptancePolicy((KEY_A, KEY_B), (2,)),
                "valid Ed25519 signatures do not satisfy a policy that permits only "
                "the composite algorithm",
            ),
            _case(
                "valid-but-not-trusted",
                untrusted,
                SecureAcceptancePolicy((KEY_B,), (1,)),
                "cryptographic validity meets while deployment trust does not",
            ),
            _case(
                "forward-not-final",
                forward,
                SecureAcceptancePolicy((KEY_B,), (1,)),
                "a nonfinal forward stream refuses before evaluating any security "
                "dimension",
                stream_end=False,
            ),
            _case(
                "empty-input",
                empty,
                SecureAcceptancePolicy((KEY_A,), (1,)),
                "zero segments fail integrity; cryptographic validity and trust "
                "meet because their universal segment conditions are vacuous",
            ),
            _case(
                "suppression-only-incomplete",
                unfolded,
                SecureAcceptancePolicy((KEY_A,), (1,)),
                "an unfolded suppress fails visibility, but zero unopened sealed "
                "frames meets the independent sealed-content dimension",
            ),
            _case(
                "same-length-observation-substitution",
                same_length_other,
                SecureAcceptancePolicy((KEY_A, KEY_B), (1,)),
                "a read observation over different bytes of the same length is "
                "refused before any dimension is evaluated",
                observation_source=two,
            ),
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    encoded = json.dumps(build(), indent=2) + "\n"
    if args.check:
        if not OUTPUT.exists() or OUTPUT.read_text() != encoded:
            raise SystemExit(f"{OUTPUT.relative_to(ROOT)} is stale")
        return
    OUTPUT.write_text(encoded)


if __name__ == "__main__":
    main()
