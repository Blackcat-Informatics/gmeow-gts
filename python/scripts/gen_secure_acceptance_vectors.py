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
    "25a804f84e01a6b1bd43de2e983e0ea0a0dd3ef7cca20ee51d63c40617aec1b8"
)
KEY_B = bytes.fromhex(
    "a58986c6319cd3c6b1ad3ee9a675c99860c61134df3cbf7027e98ceeef6272e2"
)
KEY_PUBLIC = bytes.fromhex(
    "3733096037cf4d2024800ce0d3de7cd25bad99c55e43bfecbf2ba5dd4038d391"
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
    registry = read_result[1]
    if type(registry) is not int or registry != 3:
        raise ValueError("secure acceptance requires a registry 3 read")
    capacity = read_result[3]
    if not isinstance(capacity, list):
        raise ValueError("source read_result has no capacity record")
    wire = read_wire(
        data,
        items_per_read=capacity[6],
        stored_bytes_per_frame=capacity[0],
        decoded_bytes_per_frame=capacity[1],
        decoded_bytes_per_read=capacity[5],
        first_and_second=read_result[0] == 2,
        registry_version=registry,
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
    checkpoint_algorithms: tuple[int, ...] | None = None,
    stream_end: bool | None = None,
    observation_source: Source | None = None,
) -> dict[str, object]:
    data, read_result, input_file = source.load()
    observed_data = data
    if observation_source is not None:
        observed_data, read_result, observation_file = observation_source.load()
        if len(observed_data) != len(data):
            raise ValueError("substitution case requires equal-length inputs")
    checkpoint_data, _, checkpoint_file = (checkpoint_source or source).load()
    checkpoint_policy = (
        policy
        if checkpoint_algorithms is None
        else SecureAcceptancePolicy(policy.required_key_ids, checkpoint_algorithms)
    )
    checkpoint = secure_acceptance_checkpoint(checkpoint_data, checkpoint_policy)
    observed_digest = blake3(observed_data).digest()
    capacity_record = read_result[3]
    if not isinstance(capacity_record, list) or not isinstance(
        capacity_record[10], int
    ):
        raise ValueError("source read_result has no access enumeration")

    result = _evaluate_secure_observation(
        data,
        _SecureObservation(
            input_length=len(observed_data),
            input_digest=observed_digest,
            access=capacity_record[10],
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
    if checkpoint_algorithms is not None:
        case["checkpoint_algorithms"] = list(checkpoint_algorithms)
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
                SecureAcceptancePolicy((KEY_A, KEY_B), (2,)),
                "both required signers cover every committed counted frame",
            ),
            _case(
                "required-cosignature-stripped",
                removed,
                SecureAcceptancePolicy((KEY_A, KEY_B), (2,)),
                "the exact stripped object matches its checkpoint but one required "
                "signer is absent",
            ),
            _case(
                "valid-earlier-object",
                two,
                SecureAcceptancePolicy((KEY_A, KEY_B), (2,)),
                "the earlier object remains intact and trusted but differs from the "
                "later object's checkpoint",
                checkpoint_source=later,
            ),
            _case(
                "suffix-after-authenticated-commit",
                tail,
                SecureAcceptancePolicy((KEY_B,), (2,)),
                "an ordinary frame after the authenticated commit is an uncommitted "
                "tail",
            ),
            _case(
                "unauthenticated-suppression",
                suppress,
                SecureAcceptancePolicy((KEY_B,), (2,)),
                "complete visibility with a nonzero unauthenticated suppression count "
                "is rejected",
            ),
            _case(
                "unopened-sealed-content",
                sealed,
                SecureAcceptancePolicy((KEY_PUBLIC,), (2,)),
                "the strict policy rejects unopened sealed content and reports that "
                "dimension",
            ),
            _case(
                "unregistered-signature-policy",
                two,
                SecureAcceptancePolicy((KEY_A, KEY_B), (1,)),
                "a policy naming unregistered algorithm 1 is refused before any "
                "dimension is evaluated, even with an authentic checkpoint made "
                "under a valid policy",
                checkpoint_algorithms=(2,),
            ),
            _case(
                "valid-but-not-trusted",
                untrusted,
                SecureAcceptancePolicy((KEY_B,), (2,)),
                "cryptographic validity meets while deployment trust does not",
            ),
            _case(
                "forward-not-final",
                forward,
                SecureAcceptancePolicy((KEY_B,), (2,)),
                "a nonfinal forward stream refuses before evaluating any security "
                "dimension",
                stream_end=False,
            ),
            _case(
                "empty-input",
                empty,
                SecureAcceptancePolicy((KEY_A,), (2,)),
                "zero segments fail integrity; cryptographic validity and trust "
                "meet because their universal segment conditions are vacuous",
            ),
            _case(
                "suppression-only-incomplete",
                unfolded,
                SecureAcceptancePolicy((KEY_A,), (2,)),
                "an unfolded suppress fails visibility, but zero unopened sealed "
                "frames meets the independent sealed-content dimension",
            ),
            _case(
                "same-length-observation-substitution",
                suppress,
                SecureAcceptancePolicy((KEY_A, KEY_B), (2,)),
                "a read observation over different bytes of the same length is "
                "refused before any dimension is evaluated",
                observation_source=unfolded,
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
