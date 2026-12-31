# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Compare the ordinary locator rules on the authenticated whole-read sample."""

import hashlib
import io
import json
import sys
import tomllib
from pathlib import Path

import cbor2
import check_v2_conformance as suite
from v2_inputs import Corpus

DESCRIPTION = tomllib.loads(Path(__file__).with_name("v2_locator.toml").read_text())
LOCATOR = DESCRIPTION["locator"]
RECORD = bytes.fromhex(LOCATOR["record_hex"])
PREFIX = RECORD + bytes.fromhex(LOCATOR["uint_head_hex"])
SIZE = len(PREFIX) + LOCATOR["argument_bytes"]
ENVELOPE = bytes.fromhex(DESCRIPTION["target"]["envelope_hex"])
INDEX_TYPES = DESCRIPTION["target"]["frame_types"]


def encode_locator(start, target):
    """Encode the distance to the preceding index chosen by the writer."""
    if not 0 <= target < start:
        raise ValueError("expected a preceding frame")
    return PREFIX + (start - target).to_bytes(
        LOCATOR["argument_bytes"], LOCATOR["byte_order"]
    )


def frame_type(raw, item):
    """Require both the literal envelope and a shortest unsigned type head."""
    if raw.startswith(ENVELOPE):
        value = item[1]
        if (
            type(value) is int
            and value >= 0
            and raw.startswith(cbor2.dumps(value), len(ENVELOPE))
        ):
            return value
    return None


def recognise(data):
    """The suffix has no authority to establish a top-level item boundary."""
    start = len(data) - SIZE
    if start < 0 or not data.startswith(PREFIX, start):
        return None
    distance = int.from_bytes(data[start + len(PREFIX) :], LOCATOR["byte_order"])
    if not 0 < distance <= start:
        return None
    target = start - distance
    # Restrict decoding to the candidate's permitted extent. A frame may
    # have complete intervening items between its end and the locator.
    raw = data[target:start]
    if not raw.startswith(ENVELOPE):
        return None
    try:
        item = cbor2.loads(raw, max_depth=1024)
    except cbor2.CBORDecodeError:
        return None
    return target if frame_type(raw, item) in INDEX_TYPES else None


def observe(data):
    """Walk the sample's definite records independently of suffix recognition.

    The caller supplies definite records with readable openers, correctly
    placed closing items and at most a torn tail. No recovery is attempted.
    """
    candidate = recognise(data)
    stream = io.BytesIO(data)
    segments = []
    confirmed = False
    torn = None
    while stream.tell() < len(data):
        start = stream.tell()
        try:
            item = cbor2.load(stream, max_depth=1024, allow_indefinite=False)
        except cbor2.CBORDecodeEOF:
            torn = [start, len(data)]
            break
        end = stream.tell()
        raw = data[start:end]
        if not isinstance(item, list) or not item or type(item[0]) is not int:
            raise ValueError(f"unsupported item at {start}")
        kind = item[0]
        if kind in (1, 5):
            segment = {"start": start, "items": [], "findings": []}
            segments.append(segment)
            last = None
        elif not segments or segment["items"][-1]["kind"] == 3:
            raise ValueError(f"missing opener or misplaced locator at {start}")
        position = len(segment["items"])
        entry = {"position": position, "kind": kind, "span": [start, end]}
        segment["items"].append(entry)
        segment["end"] = end
        if raw.startswith(ENVELOPE):
            entry["frame_type"] = frame_type(raw, item)
            if entry["frame_type"] in INDEX_TYPES:
                last = start
        elif raw.startswith(RECORD) and type(item[1]) is int and item[1] >= 0:
            distance = item[1]
            entry.update(
                argument_bytes=len(raw) - len(RECORD) - 1,
                distance=distance,
                distance_span=[start + len(RECORD), end],
                target=start - distance if 0 < distance <= start else None,
                selected=last,
            )
            if not raw.startswith(PREFIX) or len(raw) != SIZE:
                reason = "not_deterministic"
            elif last is None or entry["target"] != last:
                reason = "index_locator"
            else:
                if raw != encode_locator(start, last):
                    raise ValueError(f"writer disagrees with locator at {start}")
                confirmed = end == len(data) and candidate == last
                continue
            segment["findings"].append(
                {
                    "position": position,
                    "code": DESCRIPTION["findings"][reason]["code"],
                    "reason": reason,
                }
            )
        elif kind not in (1, 4, 5):
            raise ValueError(f"unsupported item at {start}")
    return {
        "candidate": candidate,
        "confirmed": confirmed,
        "segments": segments,
        "torn": torn,
    }


def observed_fields(trace):
    """Project the walk onto the compared P7 fields using P2 option shapes."""
    segments = []
    for ordinal, seg in enumerate(trace["segments"]):
        frames = []
        for entry in seg["items"]:
            if "frame_type" in entry:
                start, end = entry["span"]
                value = entry["frame_type"]
                kind = [1] if value is None else [2, value]
                frames.append([entry["position"], start, end - start, kind])
        findings = []
        for finding in seg["findings"]:
            pos = finding["position"]
            code, reason = DESCRIPTION["findings"][finding["reason"]]["numbers"]
            start, end = seg["items"][pos]["span"]
            extent = [[2, start], [2, end - start]] if code == 7 else [[1], [1]]
            findings.append([code, [2, reason], [1], [2, pos], *extent, [1]])
        segments.append(
            [ordinal, seg["start"], seg["end"] - seg["start"], frames, findings]
        )
    file_findings = []
    if trace["torn"]:
        start, end = trace["torn"]
        file_findings.append([9, [1], [1], [1], [2, start], [2, end - start], [1]])
    return [segments, file_findings]


def compare(job, data, read_result, suffix):
    """Compare a typed projection only. The read record omits suffix probes."""
    ident = job["id"]
    if (
        job["scope"] != "current"
        or job["access"] != "whole"
        or job["suite_sha256"] != DESCRIPTION["suite_sha256"]
        or hashlib.sha256(data).hexdigest() != job["input_sha256"]
    ):
        raise ValueError(f"{ident}: changed corpus, input or read scope")
    trace = observe(data)
    for field in ("candidate", "confirmed"):
        if trace[field] != suffix.get(field):
            raise ValueError(f"{ident}: unexpected {field}: {trace[field]}")
    record = cbor2.loads(bytes.fromhex(read_result))
    file = record[6]
    if record[1] != DESCRIPTION["registry"] or record[3][-1] != 1 or file[0] != 2:
        raise ValueError(f"{ident}: unexpected registry, access or generation")
    segments = [
        [*seg[:3], [frame[:4] for frame in seg[16]], seg[17]] for seg in file[1]
    ]
    expected = [segments, file[2]]
    actual = observed_fields(trace)
    if cbor2.dumps(actual) != cbor2.dumps(expected):
        raise ValueError(
            f"{ident}: locator projection {actual} differs from {expected}"
        )
    return {
        **{k: DESCRIPTION[k] for k in ("specification", "registry", "clauses")},
        **{
            k: job[k] for k in ("id", "suite_sha256", "input_sha256", "access", "scope")
        },
        **trace,
    }


def comparisons():
    """Authenticate the pinned inputs before comparing their observations."""
    digest, files = suite.manifest(suite.ROOT)
    if digest != DESCRIPTION["suite_sha256"]:
        raise ValueError("unexpected vector manifest revision")
    corpus = Corpus(suite.ROOT, files)
    jobs = {}
    for entry in sorted({key.split("#")[0] for key in DESCRIPTION["jobs"]}):
        selected, _ = suite.plan(suite.ROOT, entry, verify=True)
        jobs.update(selected)
    if jobs.keys() != DESCRIPTION["jobs"].keys():
        raise ValueError("the selected jobs differ from the locator description")
    for ident, (job, expected) in jobs.items():
        data = corpus.derive(job["input_file"], job.get("recipe", {}))
        yield compare(job, data, expected["read_result"], DESCRIPTION["jobs"][ident])


if __name__ == "__main__":
    try:
        for row in comparisons():
            print(json.dumps(row, sort_keys=True))
    except (OSError, ValueError, cbor2.CBORDecodeError) as error:
        sys.exit(f"locator comparison failed: {error}")
