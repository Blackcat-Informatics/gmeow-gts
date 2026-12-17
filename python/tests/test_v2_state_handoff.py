# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P12 checkpoint and handoff: the pair and each control, from independent inputs."""

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "v2_handoff_runner.py"
spec = importlib.util.spec_from_file_location("v2_handoff_runner", SCRIPT)
assert spec and spec.loader
runner = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = runner
spec.loader.exec_module(runner)

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX file adapter")

DOC = json.loads((runner.CORPUS / runner.PAIR).read_bytes())
SCRATCH = REPO / ".stage" / "handoff-test"
CASES = [(None, DOC["result"])] + [(c["label"], c["result"]) for c in DOC["controls"]]


@pytest.mark.parametrize(
    ("label", "expected"), CASES, ids=[c[0] or "pair" for c in CASES]
)
def test_handoff_outcome(label, expected):
    assert runner.run_pair(label, SCRATCH, DOC) == expected


def test_pair_charges_match_the_stated_subcounts():
    result, _ = runner.scenario(None, SCRATCH, DOC)
    # Source selection: two passes over two decisions and the selected page.
    assert result.selection_opens == (13280, 6)
    # Candidate banks: four slots of 336 protected bytes.
    assert result.candidate_opens == (1344, 4)
    assert result.working_bytes_written == 0
    # Two schema fields in each of the two definitions.
    assert result.charges["fields"] == 4


@pytest.mark.parametrize("index", [0, 1])
def test_release_writer_reproduces_the_signed_prefix(index, monkeypatch):
    # The writer takes only the asset bodies, key, context and signer, and
    # writes the corpus prefix again byte for byte, signature included.
    import tempfile

    case = DOC["cases"][index]
    directory = runner.CORPUS / "P12/working-state-handoff"
    SCRATCH.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(tempfile, "tempdir", str(SCRATCH))
    admitted, raw = runner.admission(case, runner.Ledger(0), directory)
    key = (runner.CORPUS / "P12/validator.bin").read_bytes()
    held = runner.HeldKey(runner.key_identifier(2, key), 2, key)
    trust = runner.Trust(held, frozenset([held.key_id]))
    release = runner.admit_release(
        raw,
        admitted,
        trust,
        runner.View(),
        runner.ContentCapacity(),
        runner.Work(runner.HandoffLimits()),
    )
    written = runner.write_release(
        [(name, release.assets[p]) for name, p in admitted.assets.items()],
        segment_key=admitted.segment_key,
        context=runner.keys_context(raw[: admitted.immutable_length]),
        signer=held.key_id,
        sign=runner.SIGNER.sign,
        registry=2,  # legacy: the corpus prefixes predate P2-15
    )
    assert written.prefix == raw[: admitted.immutable_length]
    assert written.release == admitted.release


def test_a_clone_presented_as_the_successor_continues_nothing():
    # P12-22: a clone starts at epoch zero without a migration and cannot assert
    # continuation of the source. The lineage check decides, not the mapping.
    result, _ = runner.scenario("epoch-zero", SCRATCH, DOC)
    assert result.source == "current"
    assert result.continuation == "invalid"
    assert result.mapping is None and result.initialization is None


def test_dependent_effects_follow_the_candidates_own_witness():
    # Control 18 asks to switch with one effect waiting while the witness holds
    # the source head. Advancing the witness to the candidate releases it.
    stuck, _ = runner.scenario("interrupted", SCRATCH, DOC)
    assert (stuck.successor_freshness, stuck.dependent_effects) == ("unknown", 0)
    moved, _ = runner.scenario("witnessed", SCRATCH, DOC)
    assert (moved.successor_freshness, moved.dependent_effects) == ("current", 1)
    plain, _ = runner.scenario(None, SCRATCH, DOC)
    assert plain.dependent_effects == 0


def test_default_writer_output_is_registry_three(monkeypatch):
    import tempfile

    SCRATCH.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(tempfile, "tempdir", str(SCRATCH))
    written = runner.write_release(
        [("record", b"bytes")],
        segment_key=runner.SegmentKey(bytes(32), bytes(range(32))),
        context=bytes(32),
        signer=bytes(32),
        sign=lambda message: bytes(3373),
    )
    assert written.prefix.startswith(bytes.fromhex("8701020301810181018101"))


def test_an_unadmitted_source_stops_before_export():
    # A slot listing that disagrees with the file leaves the source unadmitted.
    result, _ = runner.scenario("listing-source", SCRATCH, DOC)
    assert result.source_admitted is False
    assert result.source is None and result.export is False
    assert result.dependent_effects == 0


def test_an_unadmitted_successor_withholds_export_and_effects():
    # Even with a current candidate head and an effect waiting.
    result, _ = runner.scenario("listing-successor", SCRATCH, DOC)
    assert result.successor_admitted is False
    assert result.initialization == "invalid" and result.export is False
    assert result.successor_freshness is None and result.dependent_effects == 0


@pytest.mark.parametrize(
    "label",
    [
        "stale",
        "skipped-epoch",
        "changed-value",
        "missing-map",
        "bad-bank",
        "bad-decision",
        "reuse",
        "barrier",
    ],
)
def test_export_requires_every_check_through_initialization(label):
    result, _ = runner.scenario(label, SCRATCH, DOC)
    assert result.export is False


def test_export_holds_for_the_verified_pair_whatever_the_candidates_currency():
    result, _ = runner.scenario(None, SCRATCH, DOC)
    assert result.successor_freshness == "unknown"
    assert result.export is True


def test_an_unavailable_page_key_is_opaque():
    result, _ = runner.scenario("foreign-key", SCRATCH, DOC)
    assert result.source == "opaque"
    assert result.export is False and result.source_admitted is False
    # A successor key under an unrelated identifier is equally unavailable.
    arrived, _ = runner.scenario("foreign-successor-key", SCRATCH, DOC)
    assert arrived.source == "current" and arrived.key_rotation == "opaque"
    assert arrived.export is False


def test_the_application_supplies_the_request_history(monkeypatch):
    # The engine compares what the caller derives with each committed digest.
    original = runner.Request.history
    monkeypatch.setattr(
        runner.Request, "history", lambda self, layout, state: [b"x", b"y"]
    )
    result, _ = runner.scenario(None, SCRATCH, DOC)
    assert result.source == "invalid" and result.export is False
    monkeypatch.setattr(runner.Request, "history", original)
    ok, _ = runner.scenario(None, SCRATCH, DOC)
    assert ok.source == "current"


def test_a_repeated_or_presence_field_is_an_unsupported_mapping():
    from types import SimpleNamespace

    from gts.v2.state_handoff import FieldMap, UnsupportedState, _map_image

    plain = SimpleNamespace(count=1, presence=None)
    layout = SimpleNamespace(fields=[plain], initial=bytes(1))
    for after in (
        SimpleNamespace(count=2, presence=None),
        SimpleNamespace(count=1, presence=0),
    ):
        target = SimpleNamespace(fields=[after], initial=bytes(1))
        with pytest.raises(UnsupportedState):
            _map_image(layout, b"", target, (FieldMap(0, 0),), {}, None)


def test_clone_validation_is_charged_to_the_pass():
    result, _ = runner.scenario("clone", SCRATCH, DOC)
    old, _ = runner.admission(DOC["cases"][0], runner.Ledger(0), SCRATCH / "clone")
    with pytest.raises(OverflowError):
        runner.clone(old, result, runner.HandoffLimits(fields=1))
