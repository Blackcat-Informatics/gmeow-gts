#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Write the vectors of the work budget (P7 2.2, P9 6) from the Python reader.

Each case reads one input with the two credits of its `capacity`. A read that a debit
or a signal stops has no `read_result`: the case holds the hexadecimal of its
`read_stopped` under that key. A read whose credits cover its debits holds the
`read_result`. Every stop is computed twice, by the reader that debits as it goes and by
the first debit whose running sum exceeds the credit in the complete ledger; the two
must agree.

    python scripts/gen_work_budget_vectors.py [--check]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable
from dataclasses import replace

import cbor2

import gts.v2.conversion as conversion_module
from _fixture_composite import FixtureCompositeKey
from _historical import REGISTRY_1, HistoricalSegmentWriter
from _v2_sums import CORPUS, refresh
from gts.v2._conversion_output import ConversionCapacity
from gts.v2._decode import WireError
from gts.v2.access import Access
from gts.v2.budget import (
    CRYPTOGRAPHIC,
    LABELLING,
    UINT_MAX,
    BudgetRefusal,
    Cancelled,
    WorkBudget,
    first_refusal,
)
from gts.v2.content import ContentCapacity, ContentRead, read_content
from gts.v2.conversion import convert
from gts.v2.frame import _identifier, _payload_digest, decode_frame, encode_plain_frame
from gts.v2.range import RangeAccumulator
from gts.v2.read_encoding import encode_file
from gts.v2.read_result import ReadDeclaration
from gts.v2.reader import read_wire
from gts.v2.rows import QuadRow, encode_rows
from gts.v2.sealed import RecipientKey, SealingInput
from gts.v2.signatures import HeldKey, key_identifier, signature_message
from gts.v2.stream import StreamPoint, item_boundaries, stream_point
from gts.v2.terms import BlankTerm, IriTerm, encode_terms
from gts.v2.typed_file import file_result

P3 = CORPUS / "P3"
P5 = CORPUS / "P5"
P6 = CORPUS / "P6"
P7 = CORPUS / "P7"
P8 = CORPUS / "P8"
P9 = CORPUS / "P9"
CAPACITY_FIELDS = (
    "stored_bytes_per_frame",
    "decoded_bytes_per_frame",
    "labelling_units",
    "cryptographic_units",
    "labelled_lines",
    "decoded_bytes_per_read",
    "items_per_read",
    "rebuilt_bytes_per_read",
    "formed_bytes_per_read",
    "labelled_bytes_per_read",
)
WHOLE = 1


class Output:
    """The files that a run writes, and the corpus lines that follow them."""

    def __init__(self) -> None:
        self.files: dict[str, bytes] = {}

    def put(self, relative: str, content: bytes) -> None:
        self.files[relative] = content

    def put_json(self, relative: str, document: dict) -> None:
        text = json.dumps(document, indent=1, ensure_ascii=False) + "\n"
        self.put(relative, text.encode())


def _capacity(labelling: int, cryptographic: int) -> ContentCapacity:
    return ContentCapacity(labelling_units=labelling, cryptographic_units=cryptographic)


def _capacity_json(capacity: ContentCapacity) -> dict[str, object]:
    return {
        "stored_bytes_per_frame": capacity.stored_bytes_per_frame,
        "decoded_bytes_per_frame": capacity.decoded_bytes_per_frame,
        "labelling_units": capacity.labelling_units,
        "cryptographic_units": capacity.cryptographic_units,
        "labelled_lines": capacity.labelled_lines,
        "decoded_bytes_per_read": capacity.decoded_bytes_per_read,
        "items_per_read": capacity.items_per_read,
        "rebuilt_bytes_per_read": capacity.rebuilt_bytes_per_read,
        "formed_bytes_per_read": capacity.formed_bytes_per_read,
        "labelled_bytes_per_read": capacity.labelled_bytes_per_read,
        "access": capacity.access.name.lower(),
    }


def _capacity_record(capacity: ContentCapacity) -> list[object]:
    values = _capacity_json(capacity)
    return [values[name] for name in CAPACITY_FIELDS] + [WHOLE]


def _source(data: bytes) -> Callable[[], bytes]:
    """Return a source that gives ``data`` on each call (a conversion reads twice)."""
    return lambda: data


Keys = tuple[tuple[bytes, ...], tuple[HeldKey, ...]]


def _read(
    raw: bytes,
    credits: tuple[int, int],
    keys: Keys,
    *,
    readers: int,
    signalled: bool = False,
    capacity: ContentCapacity | None = None,
    sealing: SealingInput | None = None,
) -> tuple[bytes, bytes | None]:
    """Return the stop encoding and the result encoding of one read; one is None.

    ``capacity`` gives the other fields of the capacity; its credits are ``credits``.
    """
    trusted, held = keys
    capacity = replace(
        capacity or ContentCapacity(),
        labelling_units=credits[0],
        cryptographic_units=credits[1],
    )
    budget = WorkBudget(*credits, cancelled=(lambda: True) if signalled else None)
    read = read_content(
        raw,
        capacity,
        trusted_keys=trusted,
        held_keys=held,
        first_and_second=readers == 2,
        registry_version=3,
        budget=budget,
        sealing_input=sealing,
    )
    if isinstance(read, BudgetRefusal | Cancelled):
        return read.encode(), None
    inputs: tuple[list[bytes], list[HeldKey]] = (
        sorted(set(trusted)),
        sorted(
            set(held), key=lambda k: cbor2.dumps([k.key_id, k.algorithm, k.public_key])
        ),
    )
    record = [
        readers,
        3,
        [],
        _capacity_record(capacity),
        [1],
        [inputs[0], [[k.key_id, k.algorithm, k.public_key] for k in inputs[1]]],
        encode_file(file_result(read, raw, capacity)),
    ]
    return b"", cbor2.dumps(record, canonical=True)


def _ledger(raw: bytes, keys: Keys, readers: int, sealing: SealingInput | None = None):
    trusted, held = keys
    budget = WorkBudget(UINT_MAX, UINT_MAX, record=True)
    read_content(
        raw,
        ContentCapacity(),
        trusted_keys=trusted,
        held_keys=held,
        first_and_second=readers == 2,
        registry_version=3,
        budget=budget,
        sealing_input=sealing,
    )
    assert budget.ledger is not None
    return budget.ledger


def _sealing_json(sealing: SealingInput) -> dict[str, object]:
    return {
        "segment_keys": [
            [entry.key_id.hex(), entry.segment_key.hex()]
            for entry in sealing.segment_keys
        ],
        "recipient_keys": [
            {
                "suite": entry.suite,
                "recipient_key_id": entry.recipient_key_id.hex(),
                "seed": entry.seed.hex(),
            }
            for entry in sealing.recipient_keys
        ],
    }


def _keys_json(keys: Keys) -> dict[str, object]:
    trusted, held = keys
    return {
        "trusted_keys": [key.hex() for key in trusted],
        "held_keys": [[k.key_id.hex(), k.algorithm, k.public_key.hex()] for k in held],
    }


def _case(
    input_file: str,
    raw: bytes,
    label: str,
    credits: tuple[int, int],
    keys: Keys,
    ledger,
    *,
    readers: int,
    signalled: bool = False,
    sealing: SealingInput | None = None,
) -> dict[str, object]:
    stop, result = _read(
        raw, credits, keys, readers=readers, signalled=signalled, sealing=sealing
    )
    expected = first_refusal(ledger, credits)
    if not signalled:
        assert (expected.encode() if expected else None) == (stop or None), label
    case: dict[str, object] = {
        "label": label,
        "input_file": input_file,
        "capacity": _capacity_json(_capacity(*credits)),
    }
    read: dict[str, object] = {}
    if keys != ((), ()):
        read.update(_keys_json(keys))
    if sealing is not None:
        read["sealing_input"] = _sealing_json(sealing)
    if signalled:
        read["signal"] = "observed at the first debit"
    if read:
        case["read"] = read
    if stop:
        case["read_stopped"] = stop.hex()
    else:
        assert result is not None
        case["read_result"] = result.hex()
    return case


def _totals(ledger) -> dict[str, int]:
    out: dict[str, int] = {}
    for debit in ledger:
        name = f"{'labelling' if debit.resource == LABELLING else 'cryptographic'}"
        out[f"{name}_stage_{debit.stage}"] = (
            out.get(f"{name}_stage_{debit.stage}", 0) + debit.units
        )
    return out


def one_quad(out: Output) -> None:
    terms_record, terms_payload = encode_terms(
        [BlankTerm(b"a"), IriTerm(b"urn:p"), IriTerm(b"urn:o")]
    )
    rows_type, rows_record, rows_payload = encode_rows([QuadRow(0, 1, 2)])
    # The stored input declares registry version 1.
    writer = HistoricalSegmentWriter(REGISTRY_1)
    writer.append(1, terms_record, terms_payload)
    writer.append(rows_type, rows_record, rows_payload)
    raw = writer.to_bytes()
    name = "read__budget__one-quad"
    out.put(f"P7/{name}.bin", raw)
    ledger = _ledger(raw, ((), ()), 2)
    totals = _totals(ledger)
    assert totals == {"labelling_stage_3": 55, "labelling_stage_4": 55}, totals
    cases = [
        _case(
            f"{name}.bin", raw, label, (credit, UINT_MAX), ((), ()), ledger, readers=2
        )
        for label, credit in (
            ("credit-0", 0),
            ("credit-54", 54),
            ("credit-55", 55),
            ("credit-109", 109),
            ("credit-110", 110),
        )
    ]
    for case in cases:
        case["result"] = {"debits_by_stage": totals}
    out.put_json(
        f"P7/{name}.json",
        {
            "name": "read/budget/one-quad",
            "status": "built and matches",
            "note": (
                "a fold of one quad with a blank subject, read with the labelling "
                "credit 0, 54, 55, 109 and 110: its own fold debits 55 units at stage "
                "3 and the fold of the file 55 at stage 4; with 54 the walk of the "
                "first run completes at 49 and its canonical line sequence debit of 6 "
                "fails with 5 units left, 55 spends the credit "
                "on the first run and stops the second at its first debit, 109 stops "
                "the second run at its last debit, and 110 reads"
            ),
            "section": "P7 2.2, L1 8.6",
            "cases": cases,
        },
    )


def forward_one_quad(out: Output) -> None:
    """P7 sections 3.7 and 3.8 exclude all labelling from a forward read."""
    file = "read__budget__one-quad.bin"
    raw = out.files[f"P7/{file}"]
    capacity = ContentCapacity(access=Access.FORWARD, labelling_units=0)
    budget = WorkBudget(0, capacity.cryptographic_units, record=True)
    point = stream_point(
        raw,
        len(raw),
        end=True,
        capacity=capacity,
        declaration=ReadDeclaration(readers=2, registry_version=3),
        budget=budget,
    )
    assert isinstance(point, StreamPoint) and budget.ledger == []
    result = point.read_result
    file_result = result[6]
    assert isinstance(file_result, list)
    assert file_result[1][0][15] == [1] and file_result[3] == [1]
    out.put_json(
        "P7/forward-zero-labelling.json",
        {
            "name": "forward-zero-labelling",
            "section": "P7 3.7 and 3.8",
            "status": "built and matches",
            "note": (
                "The one-quad input costs 55 labelling units per fold under whole "
                "access. At zero credit, forward access completes without a debit "
                "at stage 3, 4 or 6. Both content digests are absent."
            ),
            "cases": [
                {
                    "label": "forward-credit-0",
                    "input_file": file,
                    "capacity": _capacity_json(capacity),
                    "read_result": cbor2.dumps(result, canonical=True).hex(),
                    "result": {"labelling_spent": budget.spent(LABELLING)},
                }
            ],
        },
    )


def _outcome(stop: bytes) -> str:
    """Name the outcome of one read in the plain values of a `result`."""
    if not stop:
        return "labelled"
    _, resource, stage = cbor2.loads(stop)
    name = "labelling" if resource == LABELLING else "cryptographic"
    return f"budget {name} stage {stage}"


def lowering_twins(out: Output) -> None:
    """State the P3 twin-lowering case under the labelling credit of the read.

    Its reads are made with the credits on both sides of the labelling total of the
    input and with the unlimited credit, which the case's own capacity holds.
    """
    name = "P3/lowering-twins-one-component.json"
    document = json.loads((CORPUS / name).read_text(encoding="utf-8"))
    (case,) = document["cases"]
    raw = (P3 / case["input_file"]).read_bytes()
    readers = cbor2.loads(bytes.fromhex(case["read_result"]))[0]
    ledger = _ledger(raw, ((), ()), readers)
    total = sum(d.units for d in ledger if d.resource == LABELLING)
    credits = (total - 1, total, UINT_MAX)
    outcomes: dict[str, str] = {}
    for credit in credits:
        stop, _ = _read(raw, (credit, UINT_MAX), ((), ()), readers=readers)
        expected = first_refusal(ledger, (credit, UINT_MAX))
        assert (expected.encode() if expected else b"") == stop, credit
        outcomes[str(credit)] = _outcome(stop)
    assert outcomes[str(total - 1)].startswith("budget")
    capacity = dict(case["capacity"])
    assert {k: v for k, v in capacity.items() if not k.endswith("_units")} == {
        k: v
        for k, v in _capacity_json(ContentCapacity()).items()
        if not k.endswith("_units")
    }
    stop, result = _read(raw, (UINT_MAX, UINT_MAX), ((), ()), readers=readers)
    assert not stop and result is not None
    case["read_result"] = result.hex()
    case["capacity"] = _capacity_json(ContentCapacity())
    case["capacities_read"] = [
        _capacity_json(_capacity(credit, UINT_MAX)) for credit in credits
    ]
    case["result"]["reads_by_labelling_units"] = outcomes
    out.put_json(name, document)


def index_labelling_refused(out: Output) -> None:
    """Restate the P5 case of a closing index over a fold that the labelling refuses.

    The refusal is `refusal_size`: the read's `labelled_lines` is below the size of the
    fold, so no content digest exists and neither the digest nor the statistics of the
    index are compared.
    """
    stem = "index-labelling-refused"
    raw = (P5 / f"{stem}.bin").read_bytes()
    out.put(f"P5/{stem}.bin", raw)
    capacity = ContentCapacity(labelled_lines=1)
    read = read_content(raw, capacity)
    assert isinstance(read, ContentRead)
    refused = [f for f in read.findings if f.code == "labelling_refused"]
    # Once in the segment's list (the own fold) and once in the file's list.
    assert [(f.segment, f.reason) for f in refused] == [
        (0, "refusal_size"),
        (None, "refusal_size"),
    ], refused
    assert not any(f.code == "index_claim_failed" for f in read.findings)
    stop, result = _read(
        raw, (UINT_MAX, UINT_MAX), ((), ()), readers=1, capacity=capacity
    )
    assert not stop and result is not None
    case_capacity = _capacity_json(capacity)
    out.put_json(
        f"P5/{stem}.json",
        {
            "name": stem,
            "status": "built and matches",
            "note": (
                "a last index over the Paley graph on 13 vertices read with "
                "labelled_lines 1, below the size of its fold: labelling_refused "
                "with refusal_size once for the segment and once for the file, no "
                "index_claim_failed; statistics and content_digest are unverified"
            ),
            "cases": [
                {
                    "label": "",
                    "input_file": f"{stem}.bin",
                    "read_result": result.hex(),
                    "capacity": case_capacity,
                }
            ],
        },
    )


def _p6_inputs(stem: str) -> tuple[bytes, Keys, int]:
    document = json.loads((P6 / f"{stem}.json").read_text(encoding="utf-8"))
    case = document["cases"][0]
    record = cbor2.loads(bytes.fromhex(case["read_result"]))
    trusted, held = record[5]
    keys: Keys = (
        tuple(trusted),
        tuple(HeldKey(*key) for key in held),
    )
    return (P6 / case["input_file"]).read_bytes(), keys, record[0]


def signature(out: Output) -> None:
    raw, keys, readers = _p6_inputs("auth-commit-valid")
    trusted, (held,) = keys
    if trusted != (held.key_id,):
        raise ValueError("the signature example requires one trusted held key")
    name = "read__budget__signature"
    out.put(f"P7/{name}.bin", raw)
    variants: list[tuple[str, Keys, tuple[int, ...]]] = [
        ("trusted-and-held", keys, ()),
        ("held-only", ((), (held,)), ()),
        ("held-twice", ((), (held, held)), ()),
    ]
    cases: list[dict[str, object]] = []
    for prefix, offered, _ in variants:
        ledger = _ledger(raw, offered, readers)
        total = sum(d.units for d in ledger if d.resource == CRYPTOGRAPHIC)
        key_input = sum(
            d.units for d in ledger if d.resource == CRYPTOGRAPHIC and d.stage == 9
        )
        picks = {
            "trusted-and-held": (0, key_input - 1, total - 1, total),
            "held-only": (total - 1, total),
            "held-twice": (key_input, total - 1, total),
        }[prefix]
        for credit in picks:
            case = _case(
                f"{name}.bin",
                raw,
                f"{prefix}-credit-{credit}",
                (UINT_MAX, credit),
                offered,
                ledger,
                readers=readers,
            )
            case["result"] = {
                "cryptographic_key_input": key_input,
                "cryptographic_total": total,
            }
            cases.append(case)
    out.put_json(
        f"P7/{name}.json",
        {
            "name": "read/budget/signature",
            "status": "built and matches",
            "note": (
                "a signed commit read with a cryptographic credit at, below and "
                "above the debits of its key inputs (stage 9) and of its one "
                "verification (stage 5): the trusted key and its held key cost 572 "
                "and the signature 68; the held key alone costs 566 and, offered "
                "twice, 1328 for the two scans, the ordering and the one "
                "identifier, so a credit of 1328 spends itself before the "
                "signature and stops at stage 5"
            ),
            "section": "P7 2.2",
            "cases": cases,
        },
    )


def forward_signature(out: Output) -> None:
    """Record the item boundaries and the first unpaid signature of a forward read."""
    raw, (_, held), readers = _p6_inputs("auth-commit-valid")
    declaration = ReadDeclaration(readers=readers, registry_version=3, held_keys=held)
    cases = []
    for credit in (633, 634):
        capacity = ContentCapacity(
            access=Access.FORWARD, labelling_units=0, cryptographic_units=credit
        )
        case: dict[str, object] = {
            "label": f"credit-{credit}",
            "input_file": "read__budget__signature.bin",
            "capacity": _capacity_json(capacity),
            "read": {
                **_keys_json(((), held)),
                "readers": "second_only",
                "registry_version": 3,
            },
        }
        points: list[dict] = []
        work: list[dict] = []
        listing: list = []
        for at in item_boundaries(raw, capacity):
            budget = WorkBudget(0, credit, record=True)
            point = stream_point(
                raw,
                at,
                end=False,
                capacity=capacity,
                declaration=declaration,
                budget=budget,
            )
            assert budget.ledger is not None
            charges: dict[str, object] = {
                "at": at,
                "labelling_spent": budget.spent(LABELLING),
                "cryptographic_spent": budget.spent(CRYPTOGRAPHIC),
                "debits": [list(debit) for debit in budget.ledger],
            }
            work.append(charges)
            if isinstance(point, BudgetRefusal):
                assert at == len(raw) and point == BudgetRefusal(CRYPTOGRAPHIC, 5)
                case["read_stopped"] = point.encode().hex()
                break
            assert isinstance(point, StreamPoint)
            encoded = cbor2.dumps(point.read_result, canonical=True)
            listing = point.listing
            points.append(
                {
                    "at": at,
                    "end": False,
                    "result_sha256": hashlib.sha256(encoded).hexdigest(),
                    "listing": listing,
                }
            )
            if at == len(raw):
                case["read_result"] = encoded.hex()
            else:
                charges["read_result"] = encoded.hex()
        case["stream_points"] = points
        case["result"] = {
            "chunk_sizes": [len(raw), 1],
            "work_at_boundaries": work,
            "retained_listing": listing,
        }
        cases.append(case)
    out.put_json(
        "P7/stream-budget-fragmentation.json",
        {
            "name": "stream-budget-fragmentation",
            "section": "P7 2.2 and 3.8",
            "status": "built and matches",
            "note": (
                "A held composite key costs 566 units before the first byte. The blob "
                "frame delivers three arrivals before the signed commit costs 68 more. "
                "Credit 634 pays the verification. Credit 633 stops at the commit and "
                "retains the three earlier arrivals in both delivery patterns."
            ),
            "cases": cases,
        },
    )


def signatures_repeated(out: Output) -> None:
    raw, keys, readers = _p6_inputs("auth-two-commits-two-signers")
    name = "read__budget__signatures-repeated"
    out.put(f"P7/{name}.bin", raw)
    ledger = _ledger(raw, keys, readers)
    total = sum(d.units for d in ledger if d.resource == CRYPTOGRAPHIC)
    cases = []
    for label, credit in (
        ("credit-0", 0),
        ("credit-total-minus-68", total - 68),
        ("credit-total-minus-1", total - 1),
        ("credit-total", total),
    ):
        case = _case(
            f"{name}.bin",
            raw,
            label,
            (UINT_MAX, credit),
            keys,
            ledger,
            readers=readers,
        )
        case["result"] = {"cryptographic_total": total}
        cases.append(case)
    out.put_json(
        f"P7/{name}.json",
        {
            "name": "read/budget/signatures-repeated",
            "status": "built and matches",
            "note": (
                "two commits signed by two signers: every verification is debited "
                "68 units at stage 5 before it runs, so the read stops at the first "
                "verification that the remaining credit cannot cover"
            ),
            "section": "P7 2.2",
            "cases": cases,
        },
    )


def cancelled(out: Output) -> None:
    raw = (
        (P7 / "read__budget__one-quad.bin").read_bytes()
        if (P7 / "read__budget__one-quad.bin").exists()
        else out.files["P7/read__budget__one-quad.bin"]
    )
    name = "read__budget__cancelled"
    out.put(f"P7/{name}.bin", raw)
    ledger = _ledger(raw, ((), ()), 2)
    cases = [
        _case(
            f"{name}.bin",
            raw,
            "signal-observed",
            (UINT_MAX, UINT_MAX),
            ((), ()),
            ledger,
            readers=2,
            signalled=True,
        ),
        _case(
            f"{name}.bin",
            raw,
            "no-signal",
            (UINT_MAX, UINT_MAX),
            ((), ()),
            ledger,
            readers=2,
        ),
    ]
    out.put_json(
        f"P7/{name}.json",
        {
            "name": "read/budget/cancelled",
            "status": "built and matches",
            "note": (
                "the caller's signal observed at the first observation point ends "
                "the read with cancelled and no result, whatever the credits; the "
                "same read without the signal returns its result"
            ),
            "section": "P7 2.2",
            "cases": cases,
        },
    )


def _convert_ledger(raw: bytes, capacity: ConversionCapacity):
    """Return the debits of an unlimited conversion of ``raw``."""
    seen: list[WorkBudget] = []
    original = conversion_module.conversion_budget

    def spy(given: ConversionCapacity, signal: Callable[[], bool] | None = None):
        budget = WorkBudget(
            given.labelling_units,
            given.cryptographic_units,
            cancelled=signal,
            relabel=conversion_module._CONVERTER_RELABEL
            if hasattr(conversion_module, "_CONVERTER_RELABEL")
            else None,
            record=True,
        )
        seen.append(budget)
        return budget

    conversion_module.conversion_budget = spy  # type: ignore[assignment]
    try:
        convert(lambda: raw, capacity)
    finally:
        conversion_module.conversion_budget = original  # type: ignore[assignment]
    assert seen[0].ledger is not None
    return seen[0].ledger


def conversion(out: Output) -> None:
    for stem in ("convert__capacity", "convert__compaction-stop-labelling"):
        path = P9 / f"{stem}.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        case = document["cases"][0]
        raw = (P9 / case["input_file"]).read_bytes()
        unlimited = ConversionCapacity(
            labelling_units=UINT_MAX, cryptographic_units=UINT_MAX
        )
        ledger = _convert_ledger(raw, unlimited)
        step_two = 0
        for debit in ledger:
            if debit.stage != 7:
                break
            step_two += debit.units
        credits = {"credit-0": 0}
        stages = {0: 7}
        if any(d.stage == 8 for d in ledger):
            credits["credit-step-2-total"] = step_two
        for label, credit in credits.items():
            expected = first_refusal(ledger, (credit, UINT_MAX))
            assert expected is not None
            outcome = convert(
                _source(raw),
                ConversionCapacity(labelling_units=credit),
            )
            assert outcome == expected, (stem, label, outcome, expected)
        document["cases"] = [
            _conversion_case(
                case, label, credit, first_refusal(ledger, (credit, UINT_MAX))
            )
            for label, credit in credits.items()
        ]
        del stages
        document["note"] = (
            "a source whose conversion the labelling credit cannot cover, read with "
            "the credit 0 and, where the source has a compaction run, with the debits "
            "of step 2 alone: the conversion ends with the budget refusal of the "
            "labelling resource at stage 7 and at stage 8 respectively, and with no "
            "result"
        )
        out.put_json(f"P9/{stem}.json", document)


def _conversion_case(
    case: dict, label: str, credit: int, refusal: BudgetRefusal | None
) -> dict:
    assert refusal is not None
    moved = json.loads(json.dumps(case))
    moved["label"] = label
    moved["capacity"]["labelling_units"] = credit
    (entry,) = moved["result"]["conversions"]
    entry.pop("stopped", None)
    entry["read_stopped"] = refusal.encode().hex()
    return moved


def sealed_example(out: Output) -> None:
    """Write the worked example of the cryptographic credit (P7 2.2), read end to end.

    The keys frame and the sealed frame are those of the P8 wrap vector, unchanged: one
    recipient entry that unwraps the segment key, and one sealed pack whose 96-byte
    padded plaintext gives a 112-byte ciphertext. Two terms frames, each signed by one
    held composite key, follow, and a commit covers the segment.
    """
    kat = json.loads((P8 / "p8-wrap-kat.json").read_text(encoding="utf-8"))["cases"][0]
    kat_raw = (P8 / "p8-wrap-kat.bin").read_bytes()
    limits = ContentCapacity()
    (segment,) = read_wire(
        kat_raw,
        items_per_read=limits.items_per_read,
        stored_bytes_per_frame=limits.stored_bytes_per_frame,
        decoded_bytes_per_frame=limits.decoded_bytes_per_frame,
        decoded_bytes_per_read=limits.decoded_bytes_per_read,
        first_and_second=True,
    ).segments
    assert [frame.frame_type for frame in segment.frames] == [17, 18, 14]
    header, keys_item, sealed_item = segment.items[:3]
    assert header.offset == 0 and keys_item.end == sealed_item.offset
    raw = b"".join(
        kat_raw[item.offset : item.end] for item in (header, keys_item, sealed_item)
    )
    opener = segment.opener.value
    assert not isinstance(opener, WireError) and opener.identifier is not None
    head = opener.identifier
    rng = RangeAccumulator(head)
    identifiers = [frame.link.effective_identifier for frame in segment.frames[:2]]
    assert all(identifier is not None for identifier in identifiers)
    previous = identifiers[-1]
    assert previous is not None
    for identifier in identifiers:
        assert identifier is not None
        rng.append(identifier)
    signing = FixtureCompositeKey(bytes([0x41]) * 32 + bytes([0x42]) * 32)
    public = signing.public_bytes()
    signer = key_identifier(2, public)
    for id_base, label in enumerate(("a", "b")):
        content, payload = encode_terms(
            [IriTerm(f"urn:gts:p7-example:{label}".encode())], id_base=id_base
        )
        fields = b"".join(
            cbor2.dumps(field)
            for field in (
                1,
                True,
                False,
                content,
                len(payload),
                _payload_digest(payload),
            )
        )
        identifier = _identifier(previous, fields)
        signature = signing.sign(signature_message(2, signer, head, identifier))
        frame_bytes = cbor2.dumps(
            [
                2,
                1,
                True,
                False,
                content,
                len(payload),
                _payload_digest(payload),
                [1],
                payload,
                identifier,
                [[2, signer, signature]],
            ]
        )
        assert (
            decode_frame(frame_bytes, registry_version=2).computed_identifier(previous)
            == identifier
        )
        raw += frame_bytes
        rng.append(identifier)
        previous = identifier
    root = rng.root()
    raw += encode_plain_frame(previous, 14, [root.count - 1, root.digest], b"")

    recipient = kat["read"]["sealing_input"]["recipient_keys"][0]
    sealing = SealingInput(
        recipient_keys=(
            RecipientKey(
                recipient["suite"],
                bytes.fromhex(recipient["recipient_key_id"]),
                bytes.fromhex(recipient["seed"]),
            ),
        )
    )
    keys: Keys = ((), (HeldKey(signer, 2, public),))
    ledger = _ledger(raw, keys, 2, sealing)
    totals = {
        tag: sum(
            d.units for d in ledger if d.resource == CRYPTOGRAPHIC and d.stage == tag
        )
        for tag in (1, 2, 5, 9)
    }
    # P7 2.2, the worked example of the cryptographic credit.
    assert totals == {1: 38, 2: 22, 5: 136, 9: 644}, totals
    assert first_refusal(ledger, (UINT_MAX, 840)) is None
    assert first_refusal(ledger, (UINT_MAX, 839)) == BudgetRefusal(CRYPTOGRAPHIC, 5)
    name = "read__budget__sealed-example"
    out.put(f"P7/{name}.bin", raw)
    cases = []
    # The running sums of the debits are 254, 566, 576, 644, 682, 704, 772 and 840.
    for label, credit in (
        ("credit-0", 0),
        ("credit-643", 643),
        ("credit-644", 644),
        ("credit-681", 681),
        ("credit-682", 682),
        ("credit-703", 703),
        ("credit-839", 839),
        ("credit-840", 840),
    ):
        case = _case(
            f"{name}.bin",
            raw,
            label,
            (UINT_MAX, credit),
            keys,
            ledger,
            readers=2,
            sealing=sealing,
        )
        case["result"] = {"cryptographic_key_input": 644, "cryptographic_total": 840}
        cases.append(case)
    out.put_json(
        f"P7/{name}.json",
        {
            "name": "read/budget/sealed-example",
            "status": "built and matches",
            "note": (
                "the worked example of the cryptographic credit: the keys and sealed "
                "frames of the P8 wrap vector, whose recipient entry unwraps with the "
                "seed of its recipient key (tag 1, 38 units) and whose sealed pack "
                "opens "
                "(tag 2, 22 units), with the tag-9 schedule of the held composite key "
                "(566 units) and of the recipient entry (78 units), and two terms "
                "frames "
                "each signed by the held key (68 units each at stage 5); the credit "
                "840 spends the total of 840 exactly, and the credit 839 stops at the "
                "second "
                "signature with budget, cryptographic, stage 5"
            ),
            "section": "P7 2.2",
            "cases": cases,
        },
    )


def guaranteed_quads(out: Output) -> None:
    """Write the budget boundaries of a guaranteed labelled input (P7 2.2, L1 7.10).

    Three blank subjects hold the same predicate and object, so every two of them are
    twins: each rule 3 target cell is one twin class and the input is `guaranteed`. Its
    walk is search-free, and both credits still apply (P7 2.2, GUARANTEED INPUTS).
    """
    terms_record, terms_payload = encode_terms(
        [
            BlankTerm(b"a"),
            BlankTerm(b"b"),
            BlankTerm(b"c"),
            IriTerm(b"urn:p"),
            IriTerm(b"urn:o"),
        ]
    )
    rows_type, rows_record, rows_payload = encode_rows(
        [QuadRow(subject, 3, 4) for subject in range(3)]
    )
    # The stored input declares registry version 1.
    writer = HistoricalSegmentWriter(REGISTRY_1)
    writer.append(1, terms_record, terms_payload)
    writer.append(rows_type, rows_record, rows_payload)
    raw = writer.to_bytes()
    name = "read__budget__guaranteed-quads"
    out.put(f"P7/{name}.bin", raw)
    ledger = _ledger(raw, ((), ()), 2)
    total = sum(d.units for d in ledger if d.resource == LABELLING)
    assert total > 0, total
    cases = [
        _case(
            f"{name}.bin",
            raw,
            label,
            (credit, UINT_MAX),
            ((), ()),
            ledger,
            readers=2,
        )
        for label, credit in (
            ("credit-0", 0),
            ("credit-total-minus-1", total - 1),
            ("credit-total", total),
        )
    ]
    for case in cases:
        case["result"] = {"labelling_total": total}
    out.put_json(
        f"P7/{name}.json",
        {
            "name": "read/budget/guaranteed-quads",
            "status": "built and matches",
            "note": (
                "three blank subjects with one predicate and object, so every two are "
                "twins and the input is guaranteed: read with the labelling credit 0, "
                "total minus 1 and the total; the walk is search-free and every debit "
                "is still made, so the total minus 1 stops at the labelling resource "
                "and the total reads"
            ),
            "section": "P7 2.2, L1 7.10 and 8.6",
            "cases": cases,
        },
    )


def build() -> Output:
    out = Output()
    one_quad(out)
    forward_one_quad(out)
    sealed_example(out)
    guaranteed_quads(out)
    lowering_twins(out)
    index_labelling_refused(out)
    signature(out)
    forward_signature(out)
    signatures_repeated(out)
    cancelled(out)
    conversion(out)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    check = parser.parse_args(argv).check
    out = build()
    stale = [
        name
        for name, content in out.files.items()
        if not (CORPUS / name).exists() or (CORPUS / name).read_bytes() != content
    ]
    if check:
        print(f"{len(stale)} files differ")
        return 1 if stale else 0
    for name in stale:
        (CORPUS / name).write_bytes(out.files[name])
    refresh(out.files)
    print(f"{len(stale)} files written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
