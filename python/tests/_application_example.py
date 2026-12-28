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

# Regression values of the complete reads: the SHA-256 of the encoded P7 record,
# the labelling charge and the cryptographic charge. The key is the vector file,
# its view or path and, for custody, the key input. The Go table states the same
# values.
EXPECTED_READS = {
    "holder.json/holder": (
        "c528271bf6855aee3893b6794d75571c315d5b7da05ebaf585c5773c070363ca",
        72,
        893,
    ),
    "holder.json/no-key": (
        "7915f42645c290cae88ff4acabb176ef941aa287f3429dfc72e67f38f76f76c8",
        0,
        640,
    ),
    "custody.json/predecessor/b_only": (
        "7a4963ff8700e7d7d4950e121b3290f9d629db830049d56e1500383a10cbf389",
        72,
        715,
    ),
    "custody.json/predecessor/both": (
        "c4acdcc08161e74b8c378aa69319eced0d13b9313162ac1f1a41575cd8305a60",
        216,
        810,
    ),
    "custody.json/original/b_only": (
        "7b83ca57c6fc1a657b13f1109f3bb8daf0ca99a24a87afe1bf7eee03590de08f",
        72,
        783,
    ),
    "custody.json/original/both": (
        "6a82071166a25aec7bc4e7bad0e90261423ce1bb514278397d33c69494816bc3",
        216,
        878,
    ),
    "custody-controls.json/wrap/b_only": (
        "588714faf258535bde52c052a53cce0ebb7a143f1427283bdde5b5fa46367b36",
        72,
        715,
    ),
    "custody-controls.json/wrap/both": (
        "79a3aa7340bf357807ac9b52b0fb7581f890ca41a56a07435c688a10aefaeb0d",
        216,
        896,
    ),
    "custody-controls.json/shared/b_only": (
        "7a4963ff8700e7d7d4950e121b3290f9d629db830049d56e1500383a10cbf389",
        72,
        715,
    ),
    "custody-controls.json/shared/both": (
        "c4acdcc08161e74b8c378aa69319eced0d13b9313162ac1f1a41575cd8305a60",
        216,
        810,
    ),
    "custody-controls.json/derived/b_only": (
        "7a4963ff8700e7d7d4950e121b3290f9d629db830049d56e1500383a10cbf389",
        72,
        715,
    ),
    "custody-controls.json/derived/both": (
        "c4acdcc08161e74b8c378aa69319eced0d13b9313162ac1f1a41575cd8305a60",
        216,
        810,
    ),
}


def read_example(data, keys, name, recipients=()):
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
    assert EXPECTED_READS[name] == (
        sha256(cbor2.dumps(record, canonical=True)).hexdigest(),
        budget.spent(LABELLING),
        budget.spent(CRYPTOGRAPHIC),
    )
    return read


def unit(raw):
    return blake3(raw, derive_key_context="gts2 unit").digest()
