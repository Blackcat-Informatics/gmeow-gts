# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Reproduce the canonical index, stopped index, failed read and frame count cases.

Run from python/ with `uv run python scripts/gen_read_edge_vectors.py --check`.
Omit `--check` to write the results. The Paley controls distinguish work credit
from the limit of a hostile mark.
"""

import argparse
import hashlib
import io
import json
from dataclasses import replace
from pathlib import Path

import cbor2

from _historical import historical_resync
from gen_p6_read_results import _CAPACITY_ORDER, _capacity
from gts.v2.budget import UINT_MAX, BudgetRefusal
from gts.v2.canonical_check import CanonicalResult, CheckState
from gts.v2.content import ContentRead, read_content
from gts.v2.findings import FINDING_CODES, REASON_CODES, FindingRecord
from gts.v2.frame import _encode_frame
from gts.v2.header import decode_header
from gts.v2.read_encoding import _finding, encode_file
from gts.v2.segment_result import HeaderOpener, SegmentResult
from gts.v2.typed_file import CompleteVisibility, FileResult, SegmentRecord, file_result

CORPUS = Path(__file__).resolve().parents[2] / "vectors" / "v2"
INDEX = "P2/finding__canonical_violated__index"
TIE = "P2/finding__canonical_violated__tie"
STOPPED = "P5/index-after-stop"
FAILED = "P7/read__read-failed"
CASES = {
    INDEX: "",
    TIE: "",
    "P3/broken-link-no-effective-identifier": "",
    "P5/range-ill-typed-identifier": "ill-typed-identity",
    STOPPED: "graph-directory-false",
    FAILED: "",
}


def false_directory() -> bytes:
    """Change only the graph name of the exact control, preserving a valid index."""
    raw = (CORPUS / "P5/index-after-stop.exact.bin").read_bytes()
    stream = io.BytesIO(raw)
    cbor2.load(stream)  # header
    cbor2.load(stream)  # critical frame of an unassigned type
    quads = cbor2.load(stream)
    index_offset = stream.tell()
    index = cbor2.load(stream)
    payload = cbor2.loads(index[8])
    (entry,) = payload[1]
    assert entry[0] == [1] and stream.tell() == len(raw)
    entry[0] = [2, 5]
    encoded, _ = _encode_frame(quads[9], 15, index[4], cbor2.dumps(payload))
    return raw[:index_offset] + encoded


def failed_header(raw: bytes, failure: dict) -> FileResult:
    """Construct the P7 §3.1 R2 result for a read that fails after its header."""
    header = decode_header(raw)
    offset, length = failure["offset"], failure["length"]
    if not (
        header.header.canonical == 1
        and header.next_offset == offset == len(raw)
        and length > 0
    ):
        raise ValueError("expected a failed read immediately after a canonical header")
    unchecked = CheckState("unchecked", "read_failed")
    result = SegmentResult(
        ordinal=0,
        offset=0,
        length=offset,
        opener=HeaderOpener(),
        header_identifier=header.identifier,
        registry_version=header.header.registry_version,
        hash_algorithm=header.header.hash_algorithm,
        profile=header.header.profile,
        integrity="intact",
        authenticity="unauthenticated",
        anchored_frames=0,
        committed_frames=0,
        authenticated_frames=0,
        transparent_frames=(),
        canonical=CanonicalResult(True, unchecked, unchecked, unchecked, None),
        content_digest=None,
    )
    finding = FindingRecord(
        FINDING_CODES["read_failed"], None, None, offset, length, None
    )
    return FileResult(
        (SegmentRecord(result, (), ()),),
        (finding,),
        None,
        CompleteVisibility(0),
        "not_read",
        0,
    )


def finding_reading(raw: bytes, result: FileResult) -> dict:
    """Describe the P2 reading and encode its canonical violation."""
    codes = {code: name for name, code in FINDING_CODES.items()}
    reasons = {code: name for name, code in REASON_CODES.items()}
    (segment,) = result.segments
    findings = [finding for frame in segment.frames for finding in frame.findings]
    (violation,) = [
        f for f in findings if f.code == FINDING_CODES["canonical_violated"]
    ]
    descriptions = []
    for finding in findings:
        if finding.reason is None or finding.position is None:
            raise ValueError("expected a frame finding with a reason and position")
        descriptions.append(
            {
                "code": codes[finding.code],
                "reason": reasons[finding.reason],
                "position": finding.position,
            }
        )
    return {
        "input_hex": raw.hex(),
        "input_length": len(raw),
        "reader_registry_version": 3,
        "findings": descriptions,
        "expected_finding_bytes": [cbor2.dumps(_finding(violation)).hex()],
    }


def paley() -> dict[Path, bytes]:
    """Distinguish total work credit from a hostile mark's per-fold walk limit."""
    name = "finding__labelling_refused__refusal_limit"
    directory = CORPUS / "P2"
    path = directory / f"{name}.json"
    document = json.loads(path.read_bytes())
    declaration = document["cases"][0]["capacity"]
    source = directory / f"{name}.bin"
    raw = source.read_bytes()
    # A byte-targeted hostile mark names every original frame. P7 2.1 judges
    # the first segment fold and file fold, and leaves every frame untouched.
    mark = [1, [2, 0, len(raw)], 3, []]
    # The resync repeats the stored segment's registry 1 opener fields.
    marked = raw + historical_resync(
        decode_header(raw).header, offset=len(raw), marks=[mark]
    )
    marked_path = directory / f"{name}.marked.bin"
    limits = [UINT_MAX, UINT_MAX, 0, UINT_MAX, UINT_MAX, UINT_MAX, UINT_MAX, UINT_MAX]
    cases = []
    for label, body, credit, marks in (
        ("markless-zero", raw, 0, [1]),
        ("markless-sufficient", raw, UINT_MAX, [1]),
        ("marked-walk-limit", marked, UINT_MAX, [2, limits]),
    ):
        case: dict = {
            "label": label,
            "input_file": source.name if body == raw else marked_path.name,
            "capacity": {**declaration, "labelling_units": credit},
        }
        capacity = _capacity(case)
        read = read_content(body, capacity, first_and_second=False, registry_version=3)
        if label == "markless-zero":
            assert isinstance(read, BudgetRefusal) and read.stage == 3
            case["read_stopped"] = read.encode().hex()
        else:
            assert isinstance(read, ContentRead)
            result = file_result(read, body, capacity)
            assert read.fold and read.fold.labelling
            assert not read.fold.labelling.statistics.guaranteed
            if label == "marked-walk-limit":
                first, empty = result.segments
                assert not first.findings and not result.findings
                assert first.result.content_digest == result.content_digest
                assert (
                    read.own_labelling[0]
                    and not read.own_labelling[0].statistics.guaranteed
                )
                # P3-38: the non-guaranteed walk exceeds L=0. The mark has
                # no frame-level effect, and the empty segment lies outside it.
                finding = FindingRecord(
                    FINDING_CODES["labelling_refused"],
                    REASON_CODES["refusal_limit"],
                    None,
                    None,
                    None,
                    None,
                )
                first = replace(
                    first,
                    result=replace(first.result, content_digest=None),
                    findings=(finding,),
                )
                result = replace(
                    result,
                    segments=(first, empty),
                    findings=(finding,),
                    content_digest=None,
                )
                case["result"] = {
                    "code": finding.code,
                    "reason": finding.reason,
                    "severity": "warning",
                    "readings": [
                        {
                            "input_hex": body.hex(),
                            "input_length": len(body),
                            "reader_registry_version": 3,
                            "findings": [
                                {"code": "labelling_refused", "reason": "refusal_limit"}
                            ]
                            * 2,
                            "expected_finding_bytes": [
                                cbor2.dumps(_finding(finding)).hex()
                            ]
                            * 2,
                        }
                    ],
                }
            counts = [case["capacity"][field] for field in _CAPACITY_ORDER]
            case["read_result"] = cbor2.dumps(
                [1, 3, [], [*counts, 1], marks, [[], []], encode_file(result)],
                canonical=True,
            ).hex()
        cases.append(case)
    document["note"] = (
        "The original unmarked Paley graph stops at its first positive labelling debit "
        "with zero credit and completes with sufficient credit. A hostile mark "
        "targeting the original frames and a separate zero-unit mark limit give "
        "refusal_limit "
        "for the segment and file folds."
    )
    document["cases"] = cases
    return {marked_path: marked, path: (json.dumps(document, indent=1) + "\n").encode()}


def rebuild() -> dict[Path, bytes]:
    files = paley()
    for name, label in CASES.items():
        path = (CORPUS / name).with_suffix(".json")
        document = json.loads(path.read_bytes())
        (case,) = [c for c in document["cases"] if c["label"] == label]
        input_path = path.parent / case["input_file"]
        if name == TIE:
            raw = (
                CORPUS / "P7/canonical__check__two-differences.one-position.bin"
            ).read_bytes()
            files[input_path] = raw
        elif name == STOPPED:
            raw = false_directory()
            files[input_path] = raw
        else:
            raw = input_path.read_bytes()
        # These declarations are the inputs of the read, including the P2 profile claim.
        canonical_index = name in (INDEX, TIE)
        readers = 2 if canonical_index else 1
        # The stopped-index control reproduces a historical reader.
        registry = 1 if name == STOPPED else 3
        profiles = [[1, 5]] if canonical_index else []
        counts = [case["capacity"][field] for field in _CAPACITY_ORDER]
        assert case["capacity"]["access"] == "whole"
        if name == FAILED:
            result = failed_header(raw, case["read"]["read_failure"])
        else:
            capacity = _capacity(case)
            read = read_content(
                raw,
                capacity,
                first_and_second=readers == 2,
                registry_version=registry,
                holds_reference_encoder=case.get("read", {}).get(
                    "holds_reference_encoder", False
                ),
            )
            assert isinstance(read, ContentRead)
            result = file_result(read, raw, capacity)
        record = [
            readers,
            registry,
            profiles,
            [*counts, 1],
            [1],
            [[], []],
            encode_file(result),
        ]
        case["read_result"] = cbor2.dumps(record, canonical=True).hex()
        if canonical_index:
            case["result"]["readings"] = [finding_reading(raw, result)]
        files[path] = (
            json.dumps(document, ensure_ascii=False, indent=1) + "\n"
        ).encode()
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="report differences without writing"
    )
    args = parser.parse_args()
    files = rebuild()
    index = CORPUS / "P2/INDEX.md"
    sums_path = CORPUS / "SHA256SUMS"
    hashes = {
        p.relative_to(CORPUS).as_posix(): hashlib.sha256(data).hexdigest()
        for p, data in {**files, index: index.read_bytes()}.items()
    }
    sums = []
    for line in sums_path.read_text().splitlines():
        old, name = line.split("  ", 1)
        sums.append(f"{hashes.pop(name, old)}  {name}\n")
    sums.extend(f"{sha}  {name}\n" for name, sha in hashes.items())
    sums.sort(key=lambda line: line.split("  ", 1)[1])
    files[sums_path] = "".join(sums).encode()
    stale = [p for p, data in files.items() if not p.exists() or p.read_bytes() != data]
    for path in stale:
        print(path.relative_to(CORPUS))
        if not args.check:
            path.write_bytes(files[path])
    return int(args.check and bool(stale))


if __name__ == "__main__":
    raise SystemExit(main())
