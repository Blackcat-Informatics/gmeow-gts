# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Common whole read and private P4 comparisons for application examples."""

from hashlib import sha256
from pathlib import Path

import cbor2
from blake3 import blake3

from gts.v2.budget import CRYPTOGRAPHIC, LABELLING, WorkBudget
from gts.v2.compaction import FileEnd
from gts.v2.content import ContentCapacity, ContentRead, read_content
from gts.v2.read_result import SECOND_ONLY, ReadDeclaration, encode_read_result
from gts.v2.sealed import SealingInput, SegmentKey
from gts.v2.signatures import HeldKey, key_identifier
from gts.v2.typed_file import file_result

EXAMPLES = Path(__file__).resolve().parents[2] / "vectors/v2/examples"


def read_example(data, keys, expected, recipients=()):
    assert len(data) <= 1 << 20
    public = (EXAMPLES.parent / "P12/validator.bin").read_bytes()
    signer = HeldKey(key_identifier(2, public), 2, public)
    claim = ReadDeclaration(
        readers=SECOND_ONLY,
        registry_version=3,
        trusted_keys=(signer.key_id,),
        held_keys=(signer,),
    )
    capacity = ContentCapacity(labelling_units=10**9, cryptographic_units=10**9)
    budget = WorkBudget(capacity.labelling_units, capacity.cryptographic_units)
    sealing = SealingInput(
        tuple(SegmentKey(*map(bytes.fromhex, pair)) for pair in keys), recipients
    )
    read = read_content(
        data,
        capacity,
        registry_version=3,
        first_and_second=False,
        held_keys=claim.held_keys,
        trusted_keys=claim.trusted_keys,
        budget=budget,
        sealing_input=sealing,
    )
    assert isinstance(read, ContentRead)
    assert read.coverage.end == FileEnd.AT_AUTHENTICATED_COMMIT
    record = encode_read_result(claim, capacity, file_result(read, data, capacity))
    assert expected == {
        "read_sha256": sha256(cbor2.dumps(record, canonical=True)).hexdigest(),
        "labelling": budget.spent(LABELLING),
        "cryptographic": budget.spent(CRYPTOGRAPHIC),
    }
    return read


def unit(raw):
    return blake3(raw, derive_key_context="gts2 unit").digest()
