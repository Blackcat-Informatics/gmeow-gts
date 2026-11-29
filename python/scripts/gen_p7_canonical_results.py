# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Rebuild the recorded `read_result` of the P7 canonical check cases.

Each case of `vectors/v2/P7/canonical__check__*.json` that records a `read_result`
names its input file and its capacity. The read record is
`[readers, registry_version, profiles, capacity, marks, inputs, file]`. The rebuild
keeps the record's declared elements (`readers`, `registry_version`, `profiles`,
`marks`, `inputs`) and its `capacity`, which must equal the case's `capacity`. It
recomputes only the `file` element, with the Python reader and its encoder.

The reader runs with the record's trusted and held keys, whole-read access, and the
reference encoder when the case's `read` declares `holds_reference_encoder` true. The
record's `profiles` element is the reader's own claim of the profiles it implements,
so the rebuild keeps it as recorded. A case that declares profiles, marks, a sealing
input, or any other read input is refused: the rebuild does not implement those
inputs. A case that declares the encoder is refused on a runtime without the
reference encoder of P7 4.4, because its storage level would not be the one the
entry records.

The producer rewrites only the cases named with `--case`, so that each rewritten
entry is reviewed on its own. Its `--check` mode writes nothing and reports every
recorded result that differs.

Usage, from `python/`:

    # report every canonical check result that differs; rewrite nothing
    uv run python scripts/gen_p7_canonical_results.py --check

    # rewrite one named case, given as its file stem and index in `cases`
    uv run python scripts/gen_p7_canonical_results.py \
        --case canonical__check__where-it-stands[0]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import cbor2

from gen_p6_read_results import _CAPACITY_ORDER, _capacity
from gts.v2._zstd import reference_encoder_available
from gts.v2.content import read_content
from gts.v2.read_encoding import encode_file
from gts.v2.signatures import HeldKey, SignatureVerifier
from gts.v2.typed_file import file_result

P7_DIR = Path(__file__).resolve().parents[2] / "vectors" / "v2" / "P7"

_ABSENT_MARKS = [1]  # option(limits): `[1]` is absent
# The registry version the reader implements in full (P2 "Registry versions").
_READER_REGISTRY_VERSION = 1
_READ_KEYS = frozenset(
    (
        "registry_version",
        "profiles",
        "trusted_keys",
        "held_keys",
        "sealing_input",
        "marks",
        "holds_reference_encoder",
    )
)
_CASE_ID = re.compile(r"^(?P<stem>[^\[]+)\[(?P<index>\d+)\]$")


def _refuse(label: str, case: dict, record: list) -> bool:
    """Refuse a case whose record or read declares an input the rebuild does not run."""
    readers, registry_version, _, _, marks, inputs, _ = record
    if readers not in (1, 2):
        raise ValueError(
            f"{label}: readers {readers} is not a generation this rebuild reads"
        )
    if registry_version != _READER_REGISTRY_VERSION:
        raise ValueError(
            f"{label}: the record's registry version {registry_version} is not the "
            f"reader's {_READER_REGISTRY_VERSION}"
        )
    if case.get("read", {}).get("registry_version", _READER_REGISTRY_VERSION) != (
        _READER_REGISTRY_VERSION
    ):
        raise ValueError(f"{label}: the read declares another registry version")
    if marks != _ABSENT_MARKS:
        raise ValueError(f"{label}: the record declares marks, not rebuilt")
    if case["capacity"].get("access") != "whole":
        raise ValueError(f"{label}: the capacity access is not whole, not rebuilt")
    declared = case.get("read", {})
    unknown = set(declared) - _READ_KEYS
    if unknown:
        raise ValueError(f"{label}: the read declares {sorted(unknown)}, not rebuilt")
    if declared.get("profiles", []) != [] or declared.get("sealing_input") not in (
        None,
        [],
    ):
        raise ValueError(
            f"{label}: the read declares profiles or a sealing input, not rebuilt"
        )
    if declared.get("marks") is not None:
        raise ValueError(f"{label}: the read declares marks, not rebuilt")
    trusted, held = inputs
    if "trusted_keys" in declared and declared["trusted_keys"] != [
        key.hex() for key in trusted
    ]:
        raise ValueError(f"{label}: the declared trusted keys differ from the record's")
    if "held_keys" in declared and declared["held_keys"] != [
        [key.hex(), algorithm, public.hex()] for key, algorithm, public in held
    ]:
        raise ValueError(f"{label}: the declared held keys differ from the record's")
    holds = declared.get("holds_reference_encoder", False)
    if holds and not reference_encoder_available():
        raise ValueError(
            f"{label}: the read declares the reference encoder, not held here"
        )
    return holds


def rebuild(folder: Path, label: str, case: dict) -> str:
    """Return the hex of the read record of `case`, rebuilt from its input file."""
    record = cbor2.loads(bytes.fromhex(case["read_result"]))
    holds = _refuse(label, case, record)
    readers, registry_version, profiles, recorded_capacity, marks, inputs, _ = record
    counts = case["capacity"]
    if list(recorded_capacity[:9]) != [counts[name] for name in _CAPACITY_ORDER]:
        raise ValueError(f"{label}: the record's capacity differs from the case's")
    trusted, held = inputs
    verifier = SignatureVerifier(
        trusted_keys=trusted, held_keys=[HeldKey(*key) for key in held]
    )
    raw = (folder / case["input_file"]).read_bytes()
    read = read_content(
        raw,
        _capacity(case),
        verifier=verifier,
        first_and_second=readers == 2,
        holds_reference_encoder=holds,
    )
    file = encode_file(file_result(read, raw, _capacity(case)))
    rebuilt = [
        readers,
        registry_version,
        profiles,
        recorded_capacity,
        marks,
        inputs,
        file,
    ]
    return cbor2.dumps(rebuilt, canonical=True).hex()


def _cases(folder: Path):
    for path in sorted(folder.glob("canonical__check__*.json")):
        document = json.loads(path.read_text(encoding="utf-8"))
        for index, case in enumerate(document.get("cases") or []):
            if "read_result" in case:
                yield path, document, index, case


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rebuild the recorded P7 canonical check read results from inputs."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="rewrite nothing; exit 1 if any recorded result differs",
    )
    parser.add_argument(
        "--case",
        action="append",
        default=[],
        metavar="STEM[INDEX]",
        help="rewrite this case when it differs; repeat for several cases",
    )
    args = parser.parse_args(argv)
    wanted: dict[tuple[str, int], bool] = {}
    for case_id in args.case:
        match = _CASE_ID.match(case_id)
        if match is None:
            parser.error(f"--case {case_id!r} is not STEM[INDEX]")
        wanted[(match["stem"], int(match["index"]))] = False
    if args.check and wanted:
        parser.error("--check rewrites nothing; drop --case")

    differing: list[str] = []
    refused: list[str] = []
    documents: dict[Path, dict] = {}
    texts: dict[Path, str] = {}
    total = 0
    for path, document, index, case in _cases(P7_DIR):
        total += 1
        label = f"{path.stem}[{index}] {case.get('input_file')}"
        try:
            rebuilt = rebuild(P7_DIR, label, case)
        except ValueError as refusal:
            refused.append(str(refusal))
            if (path.stem, index) in wanted:
                raise SystemExit(f"refused: {refusal}") from refusal
            continue
        if rebuilt == case["read_result"]:
            continue
        differing.append(label)
        key = (path.stem, index)
        if key not in wanted:
            continue
        wanted[key] = True
        case["read_result"] = rebuilt
        documents[path] = document
        texts[path] = path.read_text(encoding="utf-8")

    missing = [f"{stem}[{index}]" for (stem, index), done in wanted.items() if not done]
    if missing:
        print(
            "not differing or not found, so not rewritten: " + ", ".join(missing),
            file=sys.stderr,
        )
        return 1
    if args.check or not wanted:
        for line in differing:
            print("differs:", line)
        for line in refused:
            print("refused:", line)
        print(
            f"{total} canonical check read results, {len(differing)} differ, "
            f"{len(refused)} refused"
        )
        return 1 if differing else 0
    for path, document in documents.items():
        original = texts[path]
        newline = "\n" if original.endswith("\n") else ""
        path.write_text(
            json.dumps(document, indent=1, ensure_ascii=False) + newline,
            encoding="utf-8",
            newline="\n",
        )
    for line in differing:
        if any(line.startswith(f"{stem}[{index}]") for stem, index in wanted):
            print("rewrote:", line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
