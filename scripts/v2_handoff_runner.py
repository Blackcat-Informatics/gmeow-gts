# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Run the P12 checkpoint and handoff jobs against the Python reference engine.

Read the job listing of `check_v2_conformance.py --list` and write one observation
per handoff job. Each job runs on separate copies of the pair under a scratch
directory. An edit changes an admitted input, a file byte or a candidate
release. A release edit is written again with the release writer and signed
with the public fixture key. The runner never reads an expected result.

    entry=P12/working-state-handoff/pair.json
    python3 scripts/check_v2_conformance.py --entry $entry --list > jobs.jsonl
    python3 scripts/v2_handoff_runner.py jobs.jsonl .stage/scratch > observed.jsonl
"""

import hashlib
import importlib.util
import io
import json
import shutil
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path

import cbor2

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python" / "src"))

from gts.v2.content import ContentCapacity, ContentRead, read_content  # noqa: E402
from gts.v2.sealed import SealingInput, SegmentKey  # noqa: E402
from gts.v2.signatures import HeldKey, key_identifier  # noqa: E402
from gts.v2.state_file import StateFile  # noqa: E402
from gts.v2.state_handoff import (  # noqa: E402
    FieldMap,
    FileAdmission,
    Handoff,
    HandoffLimits,
    SlotListing,
    Trust,
    View,
    Work,
    admit_release,
    attempt_write,
    check_clone,
    verify_handoff,
)
from gts.v2.state_image import InvalidState, Pin  # noqa: E402
from gts.v2.state_publication import (  # noqa: E402
    LockedFile,
    Storage,
    freeze_blobs,
    initial_bytes,
)
from gts.v2.state_recovery import Layout, State, layout_from_read  # noqa: E402
from gts.v2.state_slots import (  # noqa: E402
    Meter,
    Protection,
    Resources,
    pin_record,
)
from gts.v2.validation import Head  # noqa: E402

CORPUS = ROOT / "vectors" / "v2"
PAIR = "P12/working-state-handoff/pair.json"
MAPPING = (FieldMap(1, 1, "record"), FieldMap(2, 2))
INSTANCE_B = bytes([0x42]) * 32
# The fixture names each release asset `urn:handoff:<key of assets>`.
NAMESPACE = "urn:handoff:"


def _tool(name: str):
    """Load fixture tooling that lives beside the Python generators."""
    path = ROOT / "python" / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_release = _tool("state_release")
definition_record = _release.definition_record
migration_record = _release.migration_record
write_release = _release.write_release


def _fixture_signer(seed: bytes):
    return _tool("_fixture_composite").FixtureCompositeKey(seed)


# The public test seed of vectors/v2/P12/INDEX.md.
SIGNER = _fixture_signer(bytes([0x53]) * 32 + bytes([0x54]) * 32)
HEADER = cbor2.dumps([1, 2, 2, 1, [1], [1], [1]])
REBUILT = frozenset(
    (
        "substituted-manifest",
        "skipped-epoch",
        "wrong-instance",
        "changed-value",
        "epoch-zero",
    )
)


class Ledger:
    """Counters that start with the encryptions already spent."""

    def __init__(self, spent: int) -> None:
        self.encryptions = spent
        self.failures = 0

    def reserve_encryptions(self, count: int) -> None:
        if self.encryptions + count > 2**32:
            raise OverflowError("encryptions", self.encryptions + count)
        self.encryptions += count

    def reserve_failed_open(self) -> None:
        if self.failures >= 1024:
            raise OverflowError("failed opens", self.failures + 1)
        self.failures += 1

    def release_successful_open(self) -> None:
        self.failures -= 1


class Unknown:
    """A ledger whose evidence is missing. Every use is refused before the key."""

    def reserve_encryptions(self, count: int) -> None:
        raise OverflowError("counter evidence", 0)

    def reserve_failed_open(self) -> None:
        raise OverflowError("counter evidence", 0)

    def release_successful_open(self) -> None:
        raise OverflowError("counter evidence", 0)


class _NoBarrier:
    """A locked file whose durability barrier always fails."""

    def __init__(self, file: LockedFile) -> None:
        self.file = file

    def snapshot(self, expected_size: int) -> bytes:
        return self.file.snapshot(expected_size)

    def permitted(self, offset: int, size: int) -> bool:
        return self.file.permitted(offset, size)

    def write(self, offset: int, data: bytes) -> None:
        self.file.write(offset, data)

    def flush(self) -> None:
        raise OSError("durability barrier failed")


class Barrier:
    """Fail every durability barrier of the wrapped storage."""

    def __init__(self, inner: Storage) -> None:
        self.inner = inner

    @contextmanager
    def locked(self, *, exclusive: bool) -> Iterator[LockedFile]:
        with self.inner.locked(exclusive=exclusive) as file:
            yield _NoBarrier(file)


@dataclass(frozen=True, slots=True)
class Request:
    """The fixture's synthetic invocation history of the source.

    Invocation number n of 1 through 14 repeats byte n 32 times and expects
    generation n minus one. Each request sets one field element to the draft.
    """

    actor: bytes
    audience: bytes
    field: int = 2
    element: int = 0

    def body(self, layout: Layout, n: int, value: bytes) -> bytes:
        return cbor2.dumps(
            [
                layout.release,
                pin_record(layout.definition),
                n - 1,
                bytes([n]) * 32,
                self.actor,
                self.audience,
                ["changes", [[self.field, self.element, [2, value]]]],
            ]
        )

    def history(self, layout: Layout, state: State) -> list[bytes]:
        """Return the request body of each decision of the fixture's history."""
        column = layout.fields[self.field]
        value = column.decode(state.image, self.element)
        if not isinstance(value, bytes):
            raise InvalidState("draft value")
        bodies = []
        for generation, invocation, _ in state.decisions:
            if not (0 < generation < 256 and invocation == bytes([generation]) * 32):
                raise InvalidState("invocation history")
            bodies.append(self.body(layout, generation, value))
        return bodies


def pin(value) -> Pin:
    return Pin(bytes.fromhex(value[0][1]), value[1])


def admission(case: dict, ledger, directory: Path) -> tuple[FileAdmission, bytes]:
    raw = (directory / case["input_file"]).read_bytes()
    if len(raw) != case["length"] or hashlib.sha256(raw).hexdigest() != case["sha256"]:
        raise ValueError(f"{case['input_file']}: file identity mismatch")
    key_id, secret = (bytes.fromhex(v) for v in case["external_page_key"])
    segment = SegmentKey(*(bytes.fromhex(v) for v in case["external_segment_key"]))
    return (
        FileAdmission(
            release=bytes.fromhex(case["release"]),
            length=case["length"],
            immutable_length=case["immutable_length"],
            segment_key=segment,
            page_key=Protection(key_id, secret, ledger),
            epoch=case["epoch"],
            generation=case["generation"],
            predecessor=(pin(case["predecessor"][0]), pin(case["predecessor"][1])),
            assets={name: pin(p) for name, p in case["assets"].items()},
            slots=tuple(
                SlotListing(
                    s["offset"],
                    s["length"],
                    bytes.fromhex(s["identifier"]),
                    s["generation"],
                )
                for s in case["slots"]
            ),
            terminal_commit=bytes.fromhex(case["terminal_commit"]),
            selected_image=pin(case["selected_image"]),
            manifest=pin(case["manifest"]),
            namespace=NAMESPACE,
        ),
        raw,
    )


def storage(path: Path, immutable: int) -> StateFile:
    return StateFile(
        path, lambda fd: True, lambda fd, offset, size: offset >= immutable
    )


LISTINGS = frozenset(("listing-source", "listing-successor"))


def damaged(slots: tuple[SlotListing, ...]) -> tuple[SlotListing, ...]:
    """Admit a slot listing whose first identifier differs from the file's."""
    first = replace(slots[0], identifier=bytes(32))
    return (first, *slots[1:])


def keys_context(prefix: bytes) -> bytes:
    """Read the segment key context from the keys frame of a prefix."""
    stream = io.BytesIO(prefix[len(HEADER) :])
    frame = cbor2.CBORDecoder(stream).decode()
    return cbor2.loads(frame[8])[0][0][2]


def rebuild(
    label: str,
    scratch: Path,
    old: FileAdmission,
    new: FileAdmission,
    raw: bytes,
    trust: Trust,
) -> FileAdmission:
    """Write the candidate again with one named edit, re-signed under the P6 key.

    Rebuild every dependent record, pin, outer encoding and signature. The edit
    reaches the working segment only where the edited release still admits a
    layout. The two continuity edits keep the original working segment, which
    no check reads once the continuation fails.
    """
    held = admit_release(
        raw, new, trust, View(), ContentCapacity(), Work(HandoffLimits())
    )
    bodies = {name: held.assets[pin] for name, pin in new.assets.items()}
    d = cbor2.loads(bodies["definition"])
    parts = {
        "instance": d[2],
        "epoch": d[3],
        "schema": Pin.parse(d[4]),
        "layout": Pin.parse(d[5]),
        "initial": Pin.parse(d[6]),
        "pages": d[7],
        "key_id": d[8][1][1],
        "migration": Pin.parse(d[9][1]),
    }
    if definition_record(**parts) != bodies["definition"]:
        raise ValueError("the definition record does not re-encode")
    old_definition, old_manifest, _ = (
        Pin.parse(p) for p in cbor2.loads(bodies["migration"])
    )
    if label == "substituted-manifest":
        manifest = cbor2.loads(bodies["manifest"])
        manifest[2] = new.release
        bodies["manifest"] = cbor2.dumps(manifest)
        old_manifest = Pin.of(bodies["manifest"])
        bodies["migration"] = migration_record(
            old_definition, old_manifest, parts["initial"]
        )
    elif label == "skipped-epoch":
        parts["epoch"] = 9
    elif label == "wrong-instance":
        parts["instance"] = INSTANCE_B
    elif label == "epoch-zero":
        # A clone presented as the successor: epoch zero, no migration.
        parts["epoch"] = 0
    elif label == "changed-value":
        bodies["initial"] = bodies["initial"][:-5] + b"other"
        parts["initial"] = Pin.of(bodies["initial"])
        bodies["migration"] = migration_record(
            old_definition, old_manifest, parts["initial"]
        )
    else:
        raise ValueError(f"no signed rebuild for {label}")
    parts["migration"] = None if label == "epoch-zero" else Pin.of(bodies["migration"])
    bodies["definition"] = definition_record(**parts)
    written = write_release(
        [(name, bodies[name]) for name in new.assets],
        segment_key=new.segment_key,
        context=keys_context(raw[: new.immutable_length]),
        signer=trust.key.key_id,
        sign=SIGNER.sign,
    )
    tail = raw[new.immutable_length :]
    slots, manifest = new.slots, new.manifest
    path = scratch / "successor.gts"
    if label in ("substituted-manifest", "changed-value"):
        read = read_content(
            written.prefix,
            ContentCapacity(),
            trusted_keys=[trust.key.key_id],
            held_keys=[trust.key],
            sealing_input=SealingInput(segment_keys=(new.segment_key,)),
            registry_version=3,
        )
        if not isinstance(read, ContentRead):
            raise ValueError("rebuilt release capacity")
        key = Protection(new.page_key.key_id, new.page_key.secret, Ledger(0))
        layout = layout_from_read(
            read,
            written.prefix,
            written.release,
            written.assets["definition"],
            max_elements=HandoffLimits().fields,
            key=key,
            revision=2,
            predecessor=(old_definition, old_manifest),
        )
        meter = Meter(Resources(1 << 24, 1 << 24, 1 << 30, 1 << 16))
        data = initial_bytes(layout, meter)
        path.write_bytes(data)
        slots = tuple(
            SlotListing(
                slot.offset,
                slot.end - slot.offset,
                data[slot.id_at : slot.id_at + 32],
                0,
            )
            for bank in layout.banks
            for slot in bank
        )
        _, frozen = freeze_blobs(storage(path, len(written.prefix)), layout, meter)
        manifest = Pin.of(frozen)
    else:
        data = written.prefix + tail
        path.write_bytes(data)
    return replace(
        new,
        release=written.release,
        length=len(data),
        immutable_length=len(written.prefix),
        assets=written.assets,
        slots=slots,
        manifest=manifest,
        selected_image=written.assets["initial"],
    )


def scenario(label: str | None, scratch: Path, doc: dict) -> tuple[Handoff, dict]:
    """Run one job on fresh copies. Return the engine result and scenario facts."""
    old_case, new_case = doc["cases"]
    copies = scratch / (label or "pair").replace("/", "-")
    copies.mkdir(parents=True, exist_ok=True)
    for case in doc["cases"]:
        shutil.copyfile(
            CORPUS / "P12/working-state-handoff" / case["input_file"],
            copies / case["input_file"],
        )
    old_ledger = (
        Unknown() if label == "lost-ledger" else Ledger(old_case["encryptions"])
    )
    old, _ = admission(old_case, old_ledger, copies)
    new, _ = admission(new_case, Ledger(new_case["encryptions"]), copies)
    key = (CORPUS / "P12" / "validator.bin").read_bytes()
    held = HeldKey(key_identifier(2, key), 2, key)
    if held.key_id.hex() != doc["publisher_key_id"]:
        raise ValueError("publisher key identifier mismatch")
    trust = Trust(held, frozenset([held.key_id]))
    witness = doc["source_witness"]
    trusted = Head(bytes.fromhex(witness[0]), witness[1], witness[2], pin(witness[3]))
    head: Head | None = trusted
    request = Request(bytes([0x61]) * 32, bytes([0x62]) * 32)
    limits = HandoffLimits()
    view = View()
    # Dependent effects that wait on a switch to the candidate. The pair only
    # verifies. Control 18 asks to switch with one effect waiting, while the
    # external witness still holds the source head. The "witnessed" scenario
    # (not a vector control) advances that witness to the candidate.
    effects = 1 if label in ("interrupted", "witnessed") or label in LISTINGS else 0
    successor_head: Head | None = None
    if label == "witnessed" or label in LISTINGS:
        successor_head = Head(trusted.instance, new.epoch, 0, new.manifest)
    mapping: tuple[FieldMap, ...] | None = MAPPING
    if label == "listing-source":
        old = replace(old, slots=damaged(old.slots))
    elif label == "listing-successor":
        new = replace(new, slots=damaged(new.slots))
    if label in REBUILT:
        if SIGNER.public_bytes() != key:
            raise ValueError("the fixture seed does not match the publisher key")
        raw = (copies / "successor.gts").read_bytes()
        # The signer keeps its scratch files below the job directory.
        previous, tempfile.tempdir = tempfile.tempdir, str(copies)
        try:
            new = rebuild(label, copies, old, new, raw, trust)
        finally:
            tempfile.tempdir = previous
    source: Storage = storage(copies / "source.gts", old.immutable_length)
    candidate: Storage = storage(copies / "successor.gts", new.immutable_length)
    if label == "stale":
        head = replace(trusted, generation=15)
    elif label == "behind":
        head = replace(trusted, generation=13)
    elif label == "unwitnessed":
        head = None
    elif label in ("hidden", "missing", "denied"):
        record = {"hidden": "hidden", "missing": "omitted", "denied": "denied"}[label]
        view = View(**{record: frozenset([pin(doc["record"]).digest])})
    elif label == "missing-map":
        mapping = None
    elif label in ("bad-bank", "bad-decision"):
        slot = new.slots[2 if label == "bad-bank" else 3]
        path = copies / "successor.gts"
        data = bytearray(path.read_bytes())
        data[slot.offset + slot.length // 2] ^= 1
        path.write_bytes(data)
    elif label == "barrier":
        source = Barrier(source)
    elif label == "reuse":
        new = replace(
            new,
            page_key=Protection(
                new.page_key.key_id, old.page_key.secret, new.page_key.ledger
            ),
        )
    elif label == "foreign-key":
        old = replace(
            old,
            page_key=Protection(bytes(32), old.page_key.secret, old.page_key.ledger),
        )
    elif label == "foreign-successor-key":
        new = replace(
            new,
            page_key=Protection(bytes(32), new.page_key.secret, new.page_key.ledger),
        )
    elif label == "no-credit":
        limits = HandoffLimits(cryptographic_operations=0)
    result = verify_handoff(
        source,
        candidate,
        old,
        new,
        trust=trust,
        head=head,
        mapping=mapping,
        history=request.history,
        capacity=ContentCapacity(),
        limits=limits,
        view=view,
        successor_head=successor_head,
        effects=effects,
    )
    extra: dict = {}
    if label in ("certified", "clone"):
        # Both scenarios start from the admitted pair of the main path.
        if not (result.source == "current" and result.successor_admitted):
            raise ValueError(f"{label}: the pair was not admitted")
    if label == "certified":
        outcome, changed = attempt_write(source, old.length, 0, b"\xff")
        extra = {"write": outcome, "changed_bytes": changed}
    elif label == "clone":
        extra = clone(old, result)
    return result, extra


def run_pair(label: str | None, scratch: Path, doc: dict) -> dict:
    result, extra = scenario(label, scratch, doc)
    return report(label, doc, result, extra)


DOC_INSTANCE = json.loads((CORPUS / PAIR).read_bytes())["instance"]


def clone(
    old: FileAdmission, result: Handoff, limits: HandoffLimits | None = None
) -> dict:
    """Create instance B from the admitted frozen image without a migration."""
    if result.frozen is None:
        raise ValueError("no frozen image")
    image = result.frozen[0]
    fresh = Protection(bytes([0x77]) * 32, bytes([0x78]) * 32, Ledger(0))
    definition = cbor2.loads(result.source_assets[old.assets["definition"]])
    definition[2] = INSTANCE_B
    definition[3] = 0
    definition[6] = [[1, Pin.of(image).digest], len(image)]
    definition[8] = ["private", [2, fresh.key_id]]
    definition[9] = [1]
    assets = {**result.source_assets, Pin.of(image): image}
    verdict, continues = check_clone(
        cbor2.dumps(definition),
        bytes.fromhex(DOC_INSTANCE),
        (old.assets["definition"], Pin.of(result.frozen[1])),
        old.page_key,
        image,
        assets,
        fresh,
        Work(limits or HandoffLimits()),
    )
    return {"clone": verdict, "continuation": continues}


UNDECIDED = object()


def observed(r: Handoff, extra: dict) -> dict:
    """Every dimension the engine decided. A check that never ran is undecided."""

    def decided(value):
        return UNDECIDED if value is None else value

    row = {
        "source": decided(r.source),
        "continuation": decided(r.continuation),
        "mapping": decided(r.mapping),
        "record": decided(r.completeness),
        "key_rotation": decided(r.key_rotation),
        "initialization": decided(r.initialization),
        "successor_freshness": decided(r.successor_freshness),
        "selected_bank": list(r.selected_bank) if r.selected_bank else UNDECIDED,
        "working_bytes_written": r.working_bytes_written,
        "guest_invocations": r.guest_invocations,
        "source_admitted": r.source_admitted,
        "successor_admitted": r.successor_admitted,
        "export": r.export,
        "status": r.status,
        "key_uses": r.key_uses,
        "dependent_effects": r.dependent_effects,
        "requested": r.capacity[1] if r.capacity else UNDECIDED,
        "image": (
            r.frozen[0].hex()
            if r.frozen
            else (None if r.status == "capacity" else UNDECIDED)
        ),
    }
    return row | extra


def report(label: str | None, doc: dict, r: Handoff, extra: dict) -> dict:
    """Project the engine's observation onto the dimensions the vector names.

    The vector's result object names the dimensions to compare. Their values
    come only from the engine. A named dimension the engine did not decide
    fails the job, so no observation can be present without its check.
    """
    if label is None:
        names = doc["result"].keys()
    else:
        names = next(c for c in doc["controls"] if c["label"] == label)["result"].keys()
    row = observed(r, extra)
    undecided = [k for k in names if row.get(k, UNDECIDED) is UNDECIDED]
    if undecided:
        raise ValueError(f"{label or 'pair'}: check not decided: {undecided}")
    return {k: row[k] for k in names}


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    jobs_path, scratch = Path(argv[1]), Path(argv[2])
    doc = json.loads((CORPUS / PAIR).read_bytes())
    labels = {f"controls/{i}": row["label"] for i, row in enumerate(doc["controls"])}
    failures = 0
    for line in jobs_path.read_text().splitlines():
        job = json.loads(line)
        name, _, suffix = job["id"].rpartition("#")
        if name != PAIR:
            continue
        label = None if suffix == "pair" else labels[suffix]
        try:
            result = run_pair(label, scratch, doc)
        except Exception as error:  # report once, omit the observation
            print(f"{job['id']}: {type(error).__name__}: {error}", file=sys.stderr)
            failures += 1
            continue
        measured = hashlib.sha256((CORPUS / job["input_file"]).read_bytes()).hexdigest()
        print(
            json.dumps(
                {
                    "id": job["id"],
                    "suite_sha256": job["suite_sha256"],
                    "input_sha256": measured,
                    "result": result,
                }
            )
        )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
