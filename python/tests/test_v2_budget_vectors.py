# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""The work budget: its worked examples, its corpus vectors and its two evaluations.

The reference evaluation is the reader that debits as it goes and stops at the first
debit its credit cannot cover. The other is `first_refusal`, which finds that debit from
the prefix sums of the complete ledger of an unlimited read. They must agree on the
refusal, the resource and the stage, for every credit at a boundary of the ledger.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from collections.abc import Iterator
from copy import copy
from dataclasses import replace
from io import BytesIO
from pathlib import Path

import cbor2
import pytest

import gts.v2.content as content_module
import gts.v2.payload as payload_module
import gts.v2.sealed as sealed_module
import gts.v2.signatures as signatures_module
from gts.v2._conversion_output import ConversionCapacity
from gts.v2.access import Access
from gts.v2.budget import (
    CANCELLED_ENCODING,
    CRYPTOGRAPHIC,
    LABELLING,
    UINT_MAX,
    BudgetExhausted,
    BudgetRefusal,
    Cancelled,
    Debit,
    WorkBudget,
    first_refusal,
    sort_charge,
)
from gts.v2.content import ContentCapacity, ContentRead, read_content
from gts.v2.conversion import convert
from gts.v2.framing import ItemFramingError, item_end
from gts.v2.header import decode_header
from gts.v2.read_result import (
    ReadDeclaration,
    _admit_declaration,
    encode_read_result,
    read_result,
)
from gts.v2.sealed import (
    RecipientKey,
    SealingInput,
    SealingInputRefused,
    SegmentKey,
)
from gts.v2.signatures import HeldKey
from gts.v2.stream import StreamPoint, stream_point
from gts.v2.typed_file import CompleteVisibility, FileResult

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "gen_work_budget_vectors.py"
sys.path.insert(0, str(_SCRIPT.parent))  # the script imports its sibling helper
_spec = importlib.util.spec_from_file_location("gen_work_budget_vectors", _SCRIPT)
assert _spec is not None and _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

_CORPUS = gen.CORPUS
_NO_KEYS = ((), ())


def test_one_sort_of_five_keys_is_charged_ninety() -> None:
    assert sort_charge([8, 24, 40, 40, 88]) == 90


def test_the_sealed_worked_example_debits_match_the_worked_table() -> None:
    """The worked example's debits, from the production read of its corpus file."""
    case = _case_of("read__budget__sealed-example", "credit-840")
    raw = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    ledger = gen._ledger(raw, _keys(case), _readers(case), _sealing(case))
    assert [(d.stage, d.units) for d in ledger] == [
        (9, 254),
        (9, 312),
        (9, 10),
        (9, 68),
        (1, 38),
        (2, 22),
        (5, 68),
        (5, 68),
    ]
    assert first_refusal(ledger, (UINT_MAX, 840)) is None
    assert first_refusal(ledger, (UINT_MAX, 839)) == BudgetRefusal(CRYPTOGRAPHIC, 5)


@pytest.mark.parametrize(
    ("credit", "stage", "provider"),
    [(681, 1, "Suite"), (703, 2, "_derive"), (703, 2, "AESGCMSIV")],
)
def test_a_short_credit_stops_before_the_sealing_provider(
    credit: int, stage: int, provider: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _case_of("read__budget__sealed-example", "credit-840")
    raw = (_CORPUS / "P7" / case["input_file"]).read_bytes()

    def unexpected(*args: object, **kwargs: object) -> None:
        pytest.fail(f"stage {stage} called {provider} before admission")

    monkeypatch.setattr(sealed_module, provider, unexpected)
    stopped = read_content(
        raw,
        ContentCapacity(cryptographic_units=credit),
        trusted_keys=_keys(case)[0],
        held_keys=_keys(case)[1],
        sealing_input=_sealing(case),
    )
    assert stopped == BudgetRefusal(CRYPTOGRAPHIC, stage)


def test_a_wrong_recipient_identifier_is_refused_before_the_file() -> None:
    """P8 4.4: an invalid sealing input ends the read before any byte of the file."""
    case = _case_of("read__budget__sealed-example", "credit-840")
    raw = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    (recipient,) = _sealing(case).recipient_keys
    wrong = SealingInput(
        recipient_keys=(replace(recipient, recipient_key_id=bytes(32)),)
    )
    with pytest.raises(SealingInputRefused) as refused:
        read_content(raw, ContentCapacity(), sealing_input=wrong)
    assert (refused.value.reason, refused.value.index) == ("recipient_key_mismatch", 0)


def test_a_sealed_frame_read_without_its_key_is_opaque_and_counted() -> None:
    """P8 7.2 and 3.6: a keyless reader leaves the sealed frame opaque and unopened."""
    case = _case_of("read__budget__sealed-example", "credit-840")
    raw = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    result = read_content(raw, ContentCapacity())
    assert result.opaque_reasons[(0, 2)] == "missing_key"
    assert result.visibility.unopened_sealed == 1


def test_a_credit_is_debited_before_the_operation_and_never_below_zero() -> None:
    budget = WorkBudget(5, 0)
    budget.debit(LABELLING, 3, "a", 5)
    assert budget.remaining == [0, 0]
    with pytest.raises(Exception, match="labelling credit at stage 4"):
        budget.debit(LABELLING, 4, "b", 1)
    assert budget.remaining == [0, 0]


_READ_NAMES = (
    "read__budget__one-quad",
    "read__budget__signature",
    "read__budget__signatures-repeated",
    "read__budget__cancelled",
    "read__budget__sealed-example",
    "read__budget__guaranteed-quads",
    "read__labelling__limit",
)


def _keys(case: dict):
    declared = case.get("read", {})
    return (
        tuple(bytes.fromhex(key) for key in declared.get("trusted_keys", [])),
        tuple(
            gen.HeldKey(bytes.fromhex(k), a, bytes.fromhex(p))
            for k, a, p in declared.get("held_keys", [])
        ),
    )


def _sealing(case: dict) -> SealingInput | None:
    declared = case.get("read", {}).get("sealing_input")
    if declared is None:
        return None
    return SealingInput(
        segment_keys=tuple(
            SegmentKey(bytes.fromhex(k), bytes.fromhex(s))
            for k, s in declared["segment_keys"]
        ),
        recipient_keys=tuple(
            RecipientKey(
                entry["suite"],
                bytes.fromhex(entry["recipient_key_id"]),
                bytes.fromhex(entry["seed"]),
            )
            for entry in declared["recipient_keys"]
        ),
    )


def _case_of(name: str, label: str) -> dict:
    document = json.loads((_CORPUS / "P7" / f"{name}.json").read_text(encoding="utf-8"))
    return next(case for case in document["cases"] if case["label"] == label)


def _read_pairs(part: str, names: tuple[str, ...]):
    for name in names:
        document = json.loads(
            (_CORPUS / part / f"{name}.json").read_text(encoding="utf-8")
        )
        for case in document["cases"]:
            yield pytest.param(part, case, id=f"{name}:{case['label']}")


@pytest.mark.parametrize(
    "part, case",
    [
        *_read_pairs("P7", _READ_NAMES),
        *_read_pairs(
            "P3", ("labelling-limit-guaranteed", "labelling-limit-not-guaranteed")
        ),
    ],
)
def test_a_vector_read_stops_or_returns_as_recorded(part: str, case: dict) -> None:
    raw = (_CORPUS / part / case["input_file"]).read_bytes()
    capacity = case["capacity"]
    credits = (capacity["labelling_units"], capacity["cryptographic_units"])
    signalled = "signal" in case.get("read", {})
    stop, result = gen._read(
        raw,
        credits,
        _keys(case),
        readers=_readers(case),
        signalled=signalled,
        sealing=_sealing(case),
    )
    if "read_stopped" in case:
        assert stop.hex() == case["read_stopped"]
        assert not signalled or stop == CANCELLED_ENCODING
    else:
        assert stop == b""
        assert result is not None
        if case.get("read", {}).get("registry_version") == 3 or (
            part == "P7" and case["input_file"].startswith("read__budget__")
        ):
            assert result.hex() == case["read_result"]


@pytest.mark.parametrize(
    "stem", ["convert__capacity", "convert__compaction-stop-labelling"]
)
def test_a_conversion_stops_at_the_stage_of_its_debit(stem: str) -> None:
    document = json.loads((_CORPUS / "P9" / f"{stem}.json").read_text(encoding="utf-8"))
    stages = set()
    for case in document["cases"]:
        raw = (_CORPUS / "P9" / case["input_file"]).read_bytes()
        outcome = convert(
            lambda raw=raw: raw,
            ConversionCapacity(labelling_units=case["capacity"]["labelling_units"]),
        )
        (entry,) = case["result"]["conversions"]
        assert isinstance(outcome, BudgetRefusal)
        assert outcome.encode().hex() == entry["read_stopped"]
        stages.add(outcome.stage)
    assert stages == {7, 8}


def _boundaries(ledger: list[Debit], resource: int, limit: int | None = None):
    total = 0
    points = {0}
    for debit in ledger:
        if debit.resource != resource:
            continue
        points.update((total, total + debit.units - 1, total + debit.units))
        total += debit.units
    ordered = sorted(p for p in points if p >= 0)
    if limit is None or len(ordered) <= limit:
        return ordered
    step = len(ordered) // limit + 1
    return ordered[::step] + ordered[-3:]


@pytest.mark.parametrize(
    "part, name",
    [
        ("P7", "read__budget__one-quad"),
        ("P7", "read__budget__signature"),
        ("P7", "read__budget__signatures-repeated"),
        ("P3", "labelling-limit-guaranteed"),
    ],
)
def test_the_reference_and_the_ledger_evaluation_agree_at_every_boundary(
    part: str, name: str
) -> None:
    document = json.loads((_CORPUS / part / f"{name}.json").read_text(encoding="utf-8"))
    case = document["cases"][-1]
    raw = (_CORPUS / part / case["input_file"]).read_bytes()
    keys = _keys(case)
    ledger = gen._ledger(raw, keys, _readers(case))
    for resource in (LABELLING, CRYPTOGRAPHIC):
        for credit in _boundaries(ledger, resource):
            credits = (
                (credit, UINT_MAX) if resource == LABELLING else (UINT_MAX, credit)
            )
            stop, _ = gen._read(raw, credits, keys, readers=_readers(case))
            expected = first_refusal(ledger, credits)
            assert (expected.encode() if expected else b"") == stop, (resource, credit)


def _readers(case: dict) -> int:
    record = case.get("read_result")
    return cbor2.loads(bytes.fromhex(record))[0] if record else 2


def test_the_not_guaranteed_graph_stops_at_sampled_boundaries_as_its_ledger_says() -> (
    None
):
    document = json.loads(
        (_CORPUS / "P3" / "labelling-limit-not-guaranteed.json").read_text(
            encoding="utf-8"
        )
    )
    case = document["cases"][-1]
    raw = (_CORPUS / "P3" / case["input_file"]).read_bytes()
    ledger = gen._ledger(raw, _NO_KEYS, 1)
    for credit in _boundaries(ledger, LABELLING, limit=24):
        stop, _ = gen._read(raw, (credit, UINT_MAX), _NO_KEYS, readers=1)
        expected = first_refusal(ledger, (credit, UINT_MAX))
        assert (expected.encode() if expected else b"") == stop, credit


def test_the_twin_lowering_case_reads_at_each_of_its_credits_as_it_states() -> None:
    document = json.loads(
        (_CORPUS / "P3" / "lowering-twins-one-component.json").read_text(
            encoding="utf-8"
        )
    )
    (case,) = document["cases"]
    raw = (_CORPUS / "P3" / case["input_file"]).read_bytes()
    readers = _readers(case)
    outcomes = case["result"]["reads_by_labelling_units"]
    assert {c["labelling_units"] for c in case["capacities_read"]} == {
        int(credit) for credit in outcomes
    }
    for credit, outcome in outcomes.items():
        stop, _ = gen._read(raw, (int(credit), UINT_MAX), _NO_KEYS, readers=readers)
        assert gen._outcome(stop) == outcome, credit
    stop, result = gen._read(raw, (UINT_MAX, UINT_MAX), _NO_KEYS, readers=readers)
    assert stop == b"" and result is not None
    assert result.hex() == case["read_result"]


@pytest.fixture
def file_reads(monkeypatch: pytest.MonkeyPatch) -> list[bytes]:
    """Record each start of the file stage of `read_content`, then let it run."""
    started: list[bytes] = []
    original = content_module.read_wire

    def recording(data: bytes, **options: object):
        started.append(data)
        return original(data, **options)

    monkeypatch.setattr(content_module, "read_wire", recording)
    return started


def _held_key() -> HeldKey:
    document = json.loads(
        (_CORPUS / "P7" / "read__budget__signature.json").read_text(encoding="utf-8")
    )
    (held,) = document["cases"][0]["read"]["held_keys"]
    return HeldKey(bytes.fromhex(held[0]), held[1], bytes.fromhex(held[2]))


def test_whole_read_labels_both_segments_and_the_file_before_signatures() -> None:
    root = _CORPUS / "P7"
    raw = (root / "read__budget__one-quad.bin").read_bytes() + (
        root / "read__budget__signature.bin"
    ).read_bytes()
    for credit, refusal in (
        (55, BudgetRefusal(LABELLING, 3)),
        (64, BudgetRefusal(LABELLING, 4)),
        (143, BudgetRefusal(CRYPTOGRAPHIC, 5)),
    ):
        capacity = ContentCapacity(labelling_units=credit, cryptographic_units=566)
        assert read_content(raw, capacity, held_keys=[_held_key()]) == refusal


@pytest.mark.parametrize(
    "part, case", list(_read_pairs("P7", ("stream-budget-fragmentation",)))
)
def test_forward_budget_retains_paid_handover_across_chunks(part, case) -> None:
    raw = (_CORPUS / part / case["input_file"]).read_bytes()
    capacity = ContentCapacity(**{**case["capacity"], "access": Access.FORWARD})
    trusted, held = _keys(case)
    declaration = ReadDeclaration(
        readers={"second_only": 1, "first_and_second": 2}[case["read"]["readers"]],
        registry_version=case["read"]["registry_version"],
        trusted_keys=trusted,
        held_keys=held,
    )
    expected = case["result"]
    for chunk_size in expected["chunk_sizes"]:
        source = bytearray()
        offset = 0
        observed = []
        stopped = None
        handed = []
        work = []
        for chunk_at in range(0, len(raw), chunk_size):
            source.extend(raw[chunk_at : chunk_at + chunk_size])
            while offset < len(source):
                try:
                    boundary = item_end(memoryview(source), offset)
                except ItemFramingError as incomplete:
                    assert incomplete.reason == "torn_tail"
                    break
                # Each stream point is the production read of the received prefix.
                # Its ledger is cumulative from admission through that observation.
                budget = WorkBudget(
                    capacity.labelling_units, capacity.cryptographic_units, record=True
                )
                point = stream_point(
                    bytes(source[:boundary]),
                    boundary,
                    end=False,
                    capacity=capacity,
                    declaration=declaration,
                    budget=budget,
                )
                assert budget.ledger is not None
                work.append(
                    (
                        boundary,
                        budget.spent(LABELLING),
                        budget.spent(CRYPTOGRAPHIC),
                        [list(debit) for debit in budget.ledger],
                    )
                )
                offset = boundary
                if isinstance(point, BudgetRefusal):
                    stopped = point.encode().hex()
                    break
                assert isinstance(point, StreamPoint)
                encoded = cbor2.dumps(point.read_result, canonical=True)
                handed = point.listing
                observed.append(
                    {
                        "at": boundary,
                        "end": point.end,
                        "result_sha256": hashlib.sha256(encoded).hexdigest(),
                        "listing": handed,
                    }
                )
            if stopped is not None:
                break
        assert stopped == case.get("read_stopped")
        assert observed == case["stream_points"]
        assert handed == expected["retained_listing"]
        assert work == [
            (
                event["at"],
                event["labelling_spent"],
                event["cryptographic_spent"],
                event["debits"],
            )
            for event in expected["work_at_boundaries"]
        ]


def test_forward_checks_a_signed_keys_frame_before_the_next_sealed_opening() -> None:
    case = _case_of("read__budget__sealed-example", "credit-840")
    raw = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    stream = BytesIO(raw)
    cbor2.load(stream)
    start = stream.tell()
    keys_frame = cbor2.load(stream)
    trusted, held = _keys(case)
    signing = gen.FixtureCompositeKey(b"A" * 32 + b"B" * 32)
    header_id = decode_header(raw).identifier
    assert header_id is not None
    subject = gen.signature_message(2, held[0].key_id, header_id, keys_frame[9])
    keys_frame[-1] = [[2, held[0].key_id, signing.sign(subject)]]
    raw = raw[:start] + cbor2.dumps(keys_frame) + stream.read()
    for access, stage in ((Access.WHOLE, 1), (Access.FORWARD, 5)):
        capacity = ContentCapacity(access=access, cryptographic_units=644)
        assert read_content(
            raw,
            capacity,
            trusted_keys=trusted,
            held_keys=held,
            sealing_input=_sealing(case),
        ) == BudgetRefusal(CRYPTOGRAPHIC, stage)


@pytest.mark.parametrize("credit", [640, 708])
def test_forward_result_and_point_charge_both_subjects_of_a_healed_frame(
    credit: int,
) -> None:
    raw, (trusted, held), readers = gen._p6_inputs("subject-healed-frame")
    declaration = ReadDeclaration(
        readers=readers, registry_version=1, trusted_keys=trusted, held_keys=held
    )
    capacity = ContentCapacity(
        access=Access.FORWARD, labelling_units=0, cryptographic_units=credit
    )
    for at in (3540, len(raw)):
        for end in (False, True):
            budget = WorkBudget(0, credit, record=True)
            point = stream_point(
                raw,
                at,
                end=end,
                capacity=capacity,
                declaration=declaration,
                budget=budget,
            )
            assert budget.spent(CRYPTOGRAPHIC) == min(
                credit, 640 if at == 3540 else 708
            )
            normal = read_result(raw[:at], capacity, declaration)
            if at == len(raw) and credit == 640:
                assert point == normal == BudgetRefusal(CRYPTOGRAPHIC, 5)
            else:
                assert isinstance(point, StreamPoint)
                assert point.read_result == normal
                assert len(point.listing) == (0 if at == 3540 else 6)


@pytest.mark.parametrize("credit", [595, 663, 664])
def test_complete_recovered_prefix_keeps_its_opening_and_signature_debits(
    credit: int,
) -> None:
    case = _case_of("stream-recovered-segment-budget", f"credit-{credit}")
    data = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    trusted, held = _keys(case)
    declaration = ReadDeclaration(
        readers={"second_only": 1, "first_and_second": 2}[case["read"]["readers"]],
        registry_version=case["read"]["registry_version"],
        trusted_keys=trusted,
        held_keys=held,
    )
    capacity = ContentCapacity(**(case["capacity"] | {"access": Access.FORWARD}))
    sealing = _sealing(case)
    complete = item_end(data, item_end(data))
    # The scope becomes visible at the complete lost item and is gone at the
    # following decision. Each direct read includes the same paid operations.
    for at in (complete, len(data)):
        normal = read_result(data[:at], capacity, declaration, sealing_input=sealing)
        for end in (False, True):
            budget = WorkBudget(0, credit, record=True)
            point = stream_point(
                data,
                at,
                end=end,
                capacity=capacity,
                declaration=declaration,
                sealing_input=sealing,
                budget=budget,
            )
            assert budget.ledger is not None
            assert [d.stage for d in budget.ledger] == {
                595: [9, 9, 9],
                663: [9, 9, 9, 2],
                664: [9, 9, 9, 2, 5],
            }[credit]
            if credit < 664:
                assert (
                    point
                    == normal
                    == BudgetRefusal(CRYPTOGRAPHIC, 2 if credit == 595 else 5)
                )
            else:
                assert isinstance(point, StreamPoint) and point.read_result == normal
                expected = next(
                    p
                    for p in case["stream_points"]
                    if p["at"] == at and p["end"] is end
                )
                assert point.listing == expected["listing"]
                assert (
                    hashlib.sha256(cbor2.dumps(normal, canonical=True)).hexdigest()
                    == expected["result_sha256"]
                )


def test_held_successor_preserves_the_source_count_for_resumption() -> None:
    case = _case_of("stream-recovered-segment-budget", "credit-664")
    _, held = _keys(case)
    capacity = ContentCapacity(access=Access.FORWARD, items_per_read=10)
    admitted = _admit_declaration(
        ReadDeclaration(held_keys=held), capacity, budget=WorkBudget(0, 664)
    )
    data = (_CORPUS / "P1" / "resync-heal-next-item-only.i-forward.bin").read_bytes()
    wire = admitted.wire(data)
    assert [
        (prefix.opener.offset, prefix.boundary, prefix.walk._count)
        for prefix in wire.recovery_prefixes
    ] == [(199, 299, 4), (199, 302, 5), (199, 397, 6)]


def test_later_boundary_first_exposes_a_recovered_signature() -> None:
    case = _case_of("stream-recovered-segment-budget", "credit-664")
    data = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    _, held = _keys(case)
    budget = WorkBudget(0, 664, record=True)
    capacity = ContentCapacity(**(case["capacity"] | {"access": Access.FORWARD}))
    admitted = _admit_declaration(
        ReadDeclaration(held_keys=held),
        capacity,
        budget=budget,
        sealing_input=_sealing(case),
    )
    wire = admitted.wire(data)
    (complete,) = wire.recovery_prefixes
    (segment,) = complete.read(data).segments
    # Schedule the two established boundaries at the end of the authenticated
    # opening and the end of the signed keys frame, using their original bytes.
    opening_end = segment.items[segment.frames[1].position].end
    partial_walk = copy(complete.walk)
    partial_walk._input = partial_walk._input[:opening_end]
    first = replace(complete, walk=partial_walk, boundary=opening_end)
    later_walk = copy(complete.walk)
    later_walk._count += 1  # One further held item has been delimited.
    later = replace(complete, walk=later_walk)
    scheduled = replace(wire, recovery_prefixes=(first, later))
    recovery = content_module._RecoveryWork(data, admitted, scheduled, {})
    recovery.advance(opening_end, 0)
    assert budget.spent(CRYPTOGRAPHIC) == 596
    recovery.advance(complete.boundary, 0)
    assert budget.ledger is not None
    assert [(debit.stage, debit.units) for debit in budget.ledger] == [
        (9, 254),
        (9, 312),
        (9, 10),
        (2, 20),
        (5, 68),
    ]


@pytest.mark.parametrize(("registry", "spent"), [(1, 634), (2, 566)])
def test_projected_signature_list_uses_the_declared_registry(
    registry: int, spent: int
) -> None:
    data = (
        _CORPUS / "P1" / "resync-item-limit-accepted.unlimited-forward.bin"
    ).read_bytes()
    data += (_CORPUS / "P6" / "sig-list-reader-registry.bin").read_bytes()
    capacity = ContentCapacity(access=Access.FORWARD)
    declaration = ReadDeclaration(registry_version=registry, held_keys=(_held_key(),))
    budget = WorkBudget(0, UINT_MAX, record=True)
    admitted = _admit_declaration(declaration, capacity, budget=budget)
    wire = admitted.wire(data)
    recovery = content_module._RecoveryWork(data, admitted, wire, {})
    recovery.advance(len(data), 0)
    assert budget.spent(CRYPTOGRAPHIC) == spent
    for end in (False, True):
        ledger = WorkBudget(UINT_MAX, UINT_MAX, record=True)
        point = stream_point(
            data,
            len(data),
            end=end,
            capacity=capacity,
            declaration=declaration,
            budget=ledger,
        )
        assert isinstance(point, StreamPoint)
        assert ledger.spent(CRYPTOGRAPHIC) == spent


def test_unsupported_typed_content_stops_recovered_openings_but_keeps_signatures() -> (
    None
):
    import gen_snapshot_recipient_vectors as snapshot

    # An older reader meets a linked terms frame using a future term kind.
    source = BytesIO((_CORPUS / "P2" / "registry__unknown__term_kind.bin").read_bytes())
    cbor2.load(source)
    terms = cbor2.load(source)
    segment = snapshot.Segment()
    segment.append(1, terms[4], terms[8])
    segment.key("A")
    segment.sealed("A", 1, terms[4], terms[8])
    # The following ordinary commit authenticates the same subject after the stop.
    start = len(segment.data)
    identifier = segment.commit()
    commit = cbor2.loads(segment.data[start:])
    signing = gen.FixtureCompositeKey(bytes([0x41]) * 32 + bytes([0x42]) * 32)
    signer = _held_key()
    commit[-1] = [
        [
            2,
            signer.key_id,
            signing.sign(
                gen.signature_message(2, signer.key_id, snapshot.opener(), identifier)
            ),
        ]
    ]
    data = (
        _CORPUS / "P1" / "resync-item-limit-accepted.unlimited-forward.bin"
    ).read_bytes()
    data += segment.data[:start] + cbor2.dumps(commit)
    sealing = SealingInput(
        segment_keys=(SegmentKey(snapshot.IDS["A"], snapshot.SK["A"]),)
    )
    budget = WorkBudget(UINT_MAX, UINT_MAX, record=True)
    point = stream_point(
        data,
        len(data),
        end=True,
        capacity=ContentCapacity(access=Access.FORWARD),
        declaration=ReadDeclaration(registry_version=2, held_keys=(signer,)),
        sealing_input=sealing,
        budget=budget,
    )
    assert isinstance(point, StreamPoint)
    assert budget.ledger is not None
    assert [(d.stage, d.units) for d in budget.ledger if d.stage != 9] == [(5, 68)]


@pytest.mark.parametrize(
    ("name", "label", "until", "at", "items", "decoded", "operations"),
    [
        (
            "read__budget__signature",
            "held-only-credit-634",
            597,
            4123,
            22,
            UINT_MAX,
            [],
        ),
        (
            "read__budget__signature",
            "held-only-credit-634",
            597,
            4123,
            23,
            UINT_MAX,
            [(5, 68)],
        ),
        ("read__budget__sealed-example", "credit-840", 1854, 2083, UINT_MAX, 5558, []),
        (
            "read__budget__sealed-example",
            "credit-840",
            1854,
            2083,
            UINT_MAX,
            5559,
            [(1, 38), (2, 22)],
        ),
    ],
)
def test_late_held_frames_use_their_original_boundary_and_allowance(
    name: str,
    label: str,
    until: int,
    at: int,
    items: int,
    decoded: int,
    operations: list[tuple[int, int]],
) -> None:
    # Both source files remain intact. P1's 206-byte-offset opener finishes at
    # the ninth held successor. The second file starts at byte 469.
    data = (
        _CORPUS / "P1" / "resync-item-limit-accepted.unlimited-forward.bin"
    ).read_bytes()
    case = _case_of(name, label)
    data += (_CORPUS / "P7" / case["input_file"]).read_bytes()
    trusted, held = _keys(case)
    declaration = ReadDeclaration(trusted_keys=trusted, held_keys=held)
    capacity = ContentCapacity(
        access=Access.FORWARD, items_per_read=items, decoded_bytes_per_read=decoded
    )
    sealing = _sealing(case)
    budget = WorkBudget(UINT_MAX, UINT_MAX, record=True)
    admitted = _admit_declaration(
        declaration, capacity, budget=budget, sealing_input=sealing
    )
    wire = admitted.wire(data)
    recovered = content_module._RecoveryWork(data, admitted, wire, {})
    for boundary, expected in ((until, []), (at, operations)):
        # The wire walk supplies every exposure. Verify the scheduler's work
        # independently of the ordinary final fold, which also sees these frames.
        recovered.advance(boundary, 0)
        assert budget.ledger is not None
        assert [
            (d.stage, d.units) for d in budget.ledger if d.stage in (1, 2, 5)
        ] == expected
        for end in (False, True):
            ledger = WorkBudget(UINT_MAX, UINT_MAX, record=True)
            point = stream_point(
                data,
                boundary,
                end=end,
                capacity=capacity,
                declaration=declaration,
                sealing_input=sealing,
                budget=ledger,
            )
            assert isinstance(point, StreamPoint) and len(point.listing) == 4
            assert ledger.ledger is not None
            assert [
                (d.stage, d.units) for d in ledger.ledger if d.stage in (1, 2, 5)
            ] == expected


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_sealed_ciphertext_and_inner_payload_have_separate_capacity_steps(
    access: Access,
) -> None:
    case = _case_of("read__budget__sealed-example", "credit-840")
    raw = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    # Read through the first sealed frame. The keys payload uses 1289 bytes,
    # the ciphertext 112 and the opened inner payload 44 (P7-44).
    end = item_end(raw, item_end(raw, item_end(raw)))
    for limit, spent, opens, opaque in (
        (1400, 1289, [], "exceeds_capacity"),
        (1401, 1401, [(1, 38), (2, 22)], "exceeds_capacity"),
        (1445, 1445, [(1, 38), (2, 22)], None),
    ):
        budget = WorkBudget(UINT_MAX, UINT_MAX, record=True)
        result = read_content(
            raw[:end],
            ContentCapacity(access=access, decoded_bytes_per_read=limit),
            sealing_input=_sealing(case),
            budget=budget,
        )
        assert isinstance(result, ContentRead)
        assert result.wire.payload_budget.decoded_total == spent
        assert result.opaque_reasons.get((0, 2)) == opaque
        assert budget.ledger is not None
        assert [(d.stage, d.units) for d in budget.ledger if d.stage in (1, 2)] == opens


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_two_segments_charge_the_decoded_allowance_in_access_order(
    access: Access,
) -> None:
    case = _case_of("read__budget__sealed-example", "credit-840")
    raw = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    end = item_end(raw, item_end(raw, item_end(raw)))
    data = raw[:end] * 2
    for limit, spent, refused, opens in (
        (2802, 2802, {0, 1}, 2) if access is Access.WHOLE else (2802, 2734, {1}, 1),
        (2845, 2802, {0, 1}, 2) if access is Access.WHOLE else (2845, 2734, {1}, 1),
        (2846, 2846, {1}, 2),
        (2890, 2890, set(), 2),
    ):
        budget = WorkBudget(UINT_MAX, UINT_MAX, record=True)
        result = read_content(
            data,
            ContentCapacity(access=access, decoded_bytes_per_read=limit),
            sealing_input=_sealing(case),
            budget=budget,
        )
        assert isinstance(result, ContentRead)
        assert result.wire.payload_budget.decoded_total == spent
        assert {
            ordinal
            for ordinal in (0, 1)
            if result.opaque_reasons.get((ordinal, 2)) == "exceeds_capacity"
        } == refused
        assert budget.ledger is not None
        assert [e.stage for e in budget.ledger if e.stage in (1, 2)] == [1, 2] * opens


def test_forward_listing_preserves_the_first_opened_inner_at_a_later_cutoff() -> None:
    case = _case_of("read__budget__sealed-example", "credit-840")
    raw = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    end = item_end(raw, item_end(raw, item_end(raw)))
    data = raw[:end] * 2
    for declared_end in (False, True):
        points = [
            stream_point(
                data,
                at,
                end=declared_end,
                capacity=ContentCapacity(
                    access=Access.FORWARD, decoded_bytes_per_read=2802
                ),
                declaration=ReadDeclaration(),
                sealing_input=_sealing(case),
            )
            for at in (end, len(data))
        ]
        first, second = points
        assert isinstance(first, StreamPoint) and isinstance(second, StreamPoint)
        assert len(first.listing) == 3 and len(second.listing) == 5
        assert second.listing[: len(first.listing)] == first.listing


@pytest.mark.parametrize(
    ("source", "capacity", "per_frame", "count"),
    [
        ("zstd-ok", 1701, UINT_MAX, 1745),
        ("nesting-payload.compressed-1024-accepted", 1444, 1400, 6032),
    ],
)
def test_refused_forward_payload_never_enters_the_decoder(
    source: str,
    capacity: int,
    per_frame: int,
    count: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = _case_of("read__budget__sealed-example", "credit-840")
    raw = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    end = item_end(raw, item_end(raw, item_end(raw)))
    following = (_CORPUS / "P1" / (source + ".bin")).read_bytes()

    def forbidden() -> None:
        pytest.fail("a refused wire payload entered the Zstandard decoder")

    monkeypatch.setattr(payload_module.zstandard, "ZstdDecompressor", forbidden)
    result = read_content(
        raw[:end] + following,
        ContentCapacity(
            access=Access.FORWARD,
            decoded_bytes_per_frame=per_frame,
            decoded_bytes_per_read=capacity,
        ),
        sealing_input=_sealing(case),
    )
    assert isinstance(result, ContentRead)
    check = result.wire.segments[1].frames[0].payload
    assert (check.state, check.reason, check.count) == (
        "unchecked",
        "total_decoded",
        count,
    )


def test_forward_resync_uses_the_decided_inner_allowance() -> None:
    from gts.v2.header import Header
    from gts.v2.resync import ResyncRefusal, encode_resync

    case = _case_of("read__budget__sealed-example", "credit-840")
    raw = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    end = item_end(raw, item_end(raw, item_end(raw)))
    damaged = raw[:end] + b"\xff"
    data = damaged + encode_resync(Header(), offset=len(damaged))
    for limit in (5540, 5541):
        budget = WorkBudget(UINT_MAX, UINT_MAX, record=True)
        result = read_content(
            data,
            ContentCapacity(access=Access.FORWARD, decoded_bytes_per_read=limit),
            sealing_input=_sealing(case),
            budget=budget,
        )
        assert isinstance(result, ContentRead)
        if limit == 5540:
            assert len(result.wire.segments) == 1
            assert result.wire.segments[0].resync_refusals == (
                ResyncRefusal(len(damaged), 5541),
            )
        else:
            assert result.wire.segments[1].opener.item.offset == len(damaged)
        assert budget.ledger is not None
        assert [d.stage for d in budget.ledger if d.stage != 9] == [1, 2]


def test_reexposing_a_sealed_frame_reuses_its_unwrap_and_opening() -> None:
    case = _case_of("read__budget__sealed-example", "credit-840")
    data = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    budget = WorkBudget(0, UINT_MAX, record=True)
    capacity = ContentCapacity(access=Access.FORWARD)
    admitted = _admit_declaration(
        ReadDeclaration(),
        capacity,
        budget=budget,
        sealing_input=_sealing(case),
    )
    shared = sealed_module.SealingReplay(lambda _: True)
    for _ in range(2):
        wire = admitted.wire(data)
        segment = wire.segments[0]
        opened = sealed_module.begin_opening(
            segment,
            budget=budget,
            sealing=admitted.sealing,
            failed_openings={},
            payload_budget=wire.payload_budget,
            decoded_bytes_per_frame=capacity.decoded_bytes_per_frame,
            reader_registry=2,
        )
        opened.replay = shared
        for at, frame in enumerate(segment.frames[:2]):
            opened.judge(at, frame, at)
        assert opened.inner[2].frame_type == 13
    assert budget.ledger is not None
    assert [debit.stage for debit in budget.ledger if debit.stage != 9] == [1, 2]


def test_healing_signature_checks_follow_their_witness_opening() -> None:
    case = _case_of("read__budget__sealed-example", "credit-840")
    stream = BytesIO((_CORPUS / "P7" / case["input_file"]).read_bytes())
    header, keys, sealed = (cbor2.load(stream) for _ in range(3))
    trusted, held = _keys(case)
    # A damaged stored identifier is healed by the existing sealed frame.
    # Two distinct records with the same key each get their own verification.
    keys[9] = bytes(32)
    keys[-1] = [[2, held[0].key_id, bytes([value]) * 3373] for value in (0, 1)]
    raw = b"".join(cbor2.dumps(item) for item in (header, keys, sealed))
    budget = WorkBudget(0, UINT_MAX, record=True)
    assert isinstance(
        read_content(
            raw,
            ContentCapacity(access=Access.FORWARD),
            trusted_keys=trusted,
            held_keys=held,
            sealing_input=_sealing(case),
            budget=budget,
        ),
        ContentRead,
    )
    assert budget.ledger is not None
    assert [d.stage for d in budget.ledger if d.stage != 9] == [5, 5, 1, 2, 5, 5]


def test_signed_seal_waits_for_healing_to_open_and_reuses_a_broken_subject() -> None:
    case = _case_of("read__budget__sealed-example", "credit-840")
    wire = (_CORPUS / "P7" / case["input_file"]).read_bytes()
    stream = BytesIO(wire)
    header, keys, sealed = (cbor2.load(stream) for _ in range(3))
    through_seal = stream.tell()
    witness = cbor2.load(stream)
    trusted, held = _keys(case)
    declaration = ReadDeclaration(readers=1, trusted_keys=trusted, held_keys=held)
    keys[-1] = sealed[-1] = [[2, held[0].key_id, bytes(3373)]]
    sealed[9] = bytes(32)
    first = cbor2.dumps(header) + cbor2.dumps(keys)
    pending = first + cbor2.dumps(sealed)
    for data, stages in (
        (first, [5]),
        (pending, [5, 5]),
        (pending + cbor2.dumps(witness), [5, 5, 1, 2, 5, 5]),
        (pending + wire[:through_seal], [5, 5, 1, 2]),
    ):
        budget = WorkBudget(0, UINT_MAX, record=True)
        result = read_result(
            data,
            ContentCapacity(access=Access.FORWARD, labelling_units=0),
            declaration,
            sealing_input=_sealing(case),
            budget=budget,
        )
        assert isinstance(result, list)
        assert budget.ledger is not None
        assert [d.stage for d in budget.ledger if d.stage != 9] == stages


@pytest.mark.parametrize("access", [Access.WHOLE, Access.FORWARD])
def test_reader_registry_admits_all_or_none_of_a_signature_list(access: Access) -> None:
    raw = (_CORPUS / "P6" / "sig-list-reader-registry.bin").read_bytes()
    stream = BytesIO(raw)
    header, first, signed = (cbor2.load(stream) for _ in range(3))
    future = signed[-1][-1]
    # A malformed stored field precedes the list. A short key follows the algorithm.
    earlier = signed.copy()
    earlier[8] = 0
    later = signed.copy()
    later[-1] = [[future[0], b"", future[2]]]
    for frame, old_count, old_reason, known_reason in (
        (signed, 2, (41, 53), (7, 7)),
        (earlier, 2, (7, 4), (7, 4)),
        (later, 0, (7, 5), (7, 7)),
    ):
        data = b"".join(
            cbor2.dumps(item, canonical=True) for item in (header, first, frame)
        )
        for version in (1, 2):
            budget = WorkBudget(UINT_MAX, UINT_MAX, record=True)
            result = read_result(
                data,
                ContentCapacity(access=access),
                ReadDeclaration(registry_version=version, held_keys=[_held_key()]),
                budget=budget,
            )
            assert isinstance(result, list)
            last = result[6][1][0][16][-1]
            assert len(last[7]) == (old_count if version == 1 else 0)
            reasons = [(f[0], f[1][1]) for f in last[10] if f[1][0] == 2]
            assert (old_reason if version == 1 else known_reason) in reasons
            assert budget.spent(CRYPTOGRAPHIC) == 566 + (
                68 if version == 1 and old_count else 0
            )


def test_the_key_inputs_are_charged_before_the_first_file_byte(
    file_reads: list[bytes],
) -> None:
    raw = (_CORPUS / "P7" / "read__budget__signature.bin").read_bytes()
    stopped = read_content(
        raw,
        ContentCapacity(cryptographic_units=565),
        held_keys=[_held_key()],
    )
    assert stopped == BudgetRefusal(CRYPTOGRAPHIC, 9)
    assert file_reads == []


@pytest.mark.parametrize(
    "entry_point", ["whole", "encode", "forward_empty", "forward_open", "forward_end"]
)
def test_tag_9_refuses_the_first_offered_key_before_asking_for_another_or_reading(
    entry_point: str,
    file_reads: list[bytes],
) -> None:
    def offered() -> Iterator[bytes]:
        yield bytes(32)
        pytest.fail("the read requested another key after its first refused debit")

    declaration = ReadDeclaration(trusted_keys=offered())
    capacity = ContentCapacity(cryptographic_units=5)
    raw = b"\x83\x00"
    if entry_point == "encode":
        empty = FileResult((), (), None, CompleteVisibility(0), "no_commit", 0)
        with pytest.raises(BudgetExhausted) as stopped:
            encode_read_result(declaration, capacity, empty)
        refusal = stopped.value.refusal
    elif entry_point == "whole":
        refusal = read_result(raw, capacity, declaration)
    else:
        refusal = stream_point(
            raw,
            0 if entry_point == "forward_empty" else 1,
            end=entry_point == "forward_end",
            capacity=replace(capacity, access=Access.FORWARD),
            declaration=declaration,
        )
    assert refusal == BudgetRefusal(CRYPTOGRAPHIC, 9)
    assert file_reads == []


@pytest.mark.parametrize("end", [False, True])
def test_forward_points_reuse_admitted_keys_and_only_read_the_offered_prefix(
    end: bool,
    file_reads: list[bytes],
) -> None:
    raw = (_CORPUS / "P7" / "stream-field-offsets.wrong-length.bin").read_bytes()
    # The item starting at 120 is incomplete at the point. Both roles require a
    # six-unit scan; the unknown algorithm has no identifier or verification charge.
    key_id = bytes(32)
    key = HeldKey(key_id, 42, b"")
    budget = WorkBudget(UINT_MAX, 12, record=True)
    point = stream_point(
        raw,
        121,
        end=end,
        capacity=ContentCapacity(access=Access.FORWARD, cryptographic_units=12),
        declaration=ReadDeclaration(trusted_keys=iter([key_id]), held_keys=iter([key])),
        budget=budget,
    )
    assert isinstance(point, StreamPoint)
    assert point.read_result[5] == [[key_id], [[key_id, 42, b""]]]
    assert budget.spent(CRYPTOGRAPHIC) == 12
    assert file_reads and all(
        raw.startswith(part) and len(part) <= 121 for part in file_reads
    )


class _Hostile(bytes):
    """A key whose logical length is 2^40 and that refuses every inspection."""

    def __len__(self) -> int:
        return 1 << 40

    def _refuse(self, *_: object) -> object:
        raise AssertionError("the entry was inspected before its debit")

    __iter__ = __getitem__ = __bytes__ = __hash__ = __eq__ = __buffer__ = _refuse


@pytest.mark.parametrize("list_name", ["trusted_keys", "held_keys"])
def test_a_hostile_large_entry_is_refused_without_encoding_or_copying_it(
    list_name: str, file_reads: list[bytes], monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_encoding(*_: object, **__: object) -> bytes:
        raise AssertionError("an entry was encoded to measure it")

    monkeypatch.setattr(signatures_module.cbor2, "dumps", no_encoding)
    entry = (
        _Hostile(b"")
        if list_name == "trusted_keys"
        else HeldKey(bytes(32), 2, _Hostile(b""))
    )
    stopped = read_content(
        b"",
        ContentCapacity(cryptographic_units=1 << 30),
        **{list_name: [entry]},
    )
    assert stopped == BudgetRefusal(CRYPTOGRAPHIC, 9)
    assert file_reads == []


class _Signal:
    """A caller's signal that turns on at a chosen observation or file event."""

    def __init__(self, at: int | None = None, after_file: list[bytes] | None = None):
        self.at = at
        self.after_file = after_file
        self.observations = 0

    def __call__(self) -> bool:
        self.observations += 1
        if self.after_file is not None:
            return bool(self.after_file)
        return self.at is not None and self.observations >= self.at


def _read_signalled(raw: bytes, signal: _Signal) -> ContentRead | Cancelled:
    budget = WorkBudget(UINT_MAX, UINT_MAX, cancelled=signal, record=True)
    return read_content(raw, ContentCapacity(), budget=budget)


def test_a_signal_before_tag_9_ends_the_read_before_the_file(
    file_reads: list[bytes],
) -> None:
    assert _read_signalled(b"", _Signal(at=1)) == Cancelled()
    assert file_reads == []


def test_a_signal_at_the_boundary_after_an_empty_tag_9_ends_the_read(
    file_reads: list[bytes],
) -> None:
    # Empty lists: the boundary before tag 9, the two ordering debits of zero units,
    # then the boundary between tag 9 and the first file byte, which debits nothing.
    assert _read_signalled(b"", _Signal(at=4)) == Cancelled()
    assert file_reads == []
    assert isinstance(_read_signalled(b"", _Signal()), ContentRead)
    assert file_reads == [b""]


def test_a_signal_at_a_stage_boundary_with_no_debit_ends_the_read(
    file_reads: list[bytes],
) -> None:
    # An empty input makes no debit after tag 9; only its stage boundaries observe.
    signal = _Signal(after_file=file_reads)
    assert _read_signalled(b"", signal) == Cancelled()
    assert file_reads == [b""]
