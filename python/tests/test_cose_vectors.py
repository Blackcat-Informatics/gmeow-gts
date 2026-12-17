# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Cross-engine COSE_Sign1 vectors (§9.2): the Python oracle gates against the
same frozen ``vectors/cose/*.json`` that the Rust/Go/TS engines do."""

from __future__ import annotations

import json
from pathlib import Path

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gts.crypto import InMemoryKeys, Signer, sign_id, verify_sig
from gts.reader import read

COSE_DIR = Path(__file__).resolve().parents[2] / "vectors" / "cose"
SIGNED_DIR = Path(__file__).resolve().parents[2] / "vectors" / "signed"


@pytest.mark.parametrize("vector", sorted(p.name for p in COSE_DIR.glob("*.json")))
def test_cose_vector_signs_and_verifies(vector: str) -> None:
    case = json.loads((COSE_DIR / vector).read_text(encoding="utf-8"))
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(case["seed"]))
    kid = case["kid"]
    frame_id = bytes.fromhex(case["frame_id"])

    # Deterministic Ed25519: signing reproduces the frozen bytes.
    assert sign_id(frame_id, Signer(kid, sk)).hex() == case["cose"]

    # The frozen COSE verifies against the (resolved) public key.
    keys = InMemoryKeys(verifiers={kid: sk.public_key()})
    assert verify_sig(bytes.fromhex(case["cose"]), frame_id, keys) == ("valid", kid)

    # No key resolved -> present but unverified.
    assert verify_sig(bytes.fromhex(case["cose"]), frame_id, InMemoryKeys()) == (
        "unverified",
        kid,
    )


def test_cose_vectors_reproducible() -> None:
    """The committed vectors are exactly what the generator emits."""
    import subprocess
    import sys

    gen = Path(__file__).parents[1] / "scripts" / "gen_cose_vectors.py"
    before = {p.name: p.read_text(encoding="utf-8") for p in COSE_DIR.glob("*.json")}
    subprocess.run([sys.executable, str(gen)], check=True, capture_output=True)
    after = {p.name: p.read_text(encoding="utf-8") for p in COSE_DIR.glob("*.json")}
    assert before == after


def test_cli_verify_key(tmp_path, capsys) -> None:
    """`gts verify --key kid:hexpub` verifies a signed file's signatures."""
    import json

    from gts.cli import main

    c = json.loads(
        (COSE_DIR.parent / "signed" / "basic.json").read_text(encoding="utf-8")
    )
    f = tmp_path / "s.gts"
    f.write_bytes(bytes.fromhex(c["gts"]))

    assert main(["verify", "--key", f"{c['kid']}:{c['pub']}", str(f)]) == 0
    out = capsys.readouterr().out
    assert out.count("signature test-kid: valid") == 2

    # A wrong key -> invalid -> exit 1.
    wrong = "0" * 64
    assert main(["verify", "--key", f"{c['kid']}:{wrong}", str(f)]) == 1


SIGALG_VECTORS = sorted(p.name for p in SIGNED_DIR.glob("sigalg-*.json"))


def test_signature_algorithm_dispatch_vector_count() -> None:
    """An empty or partial glob must fail rather than silently skip."""
    assert len(SIGALG_VECTORS) == 97


@pytest.mark.parametrize("vector", SIGALG_VECTORS)
def test_signature_algorithm_dispatch_vectors(vector: str) -> None:
    """§9.2: readers honour the declared ``alg``; unsupported is ``unverified``."""
    case = json.loads((SIGNED_DIR / vector).read_text(encoding="utf-8"))
    data = bytes.fromhex(case["gts"])
    public = Ed25519PrivateKey.from_private_bytes(
        bytes.fromhex(case["seed"])
    ).public_key()

    keyed = read(data, keys=InMemoryKeys(verifiers={case["kid"]: public}))
    assert len(keyed.signatures) == 2
    for sig in keyed.signatures:
        assert sig.status == case["status_with_key"]
        # An explicit null means no kid is reported.
        assert "reported_kid" in case
        assert sig.kid == case["reported_kid"]

    unkeyed = read(data, keys=InMemoryKeys())
    for sig in unkeyed.signatures:
        assert sig.status == case["status_without_key"]
        # An explicit null means no kid is reported.
        assert "reported_kid" in case
        assert sig.kid == case["reported_kid"]


@pytest.mark.parametrize(
    ("label", "value", "accepted"),
    [
        (2, False, False),
        (2, [], False),
        (2, [False], False),
        (3, "application/cbor", True),
        (3, 0, True),
        (3, False, False),
        (3, -1, False),
        (5, b"iv", True),
        (6, b"partial", True),
        (7, [b"", {}, b"signature"], True),
        (7, [[b"", {}, b"signature"]], True),
        (5, False, False),
        (6, 1, False),
        (7, [], False),
        (7, [b"", {}, 0], False),
        (-65537, {5: False, 6: 1, 7: []}, True),
    ],
)
def test_registered_parameters_are_typed_only_at_the_header_boundary(
    label: int, value: object, accepted: bool
) -> None:
    protected = cbor2.dumps({1: -8, label: value})
    sig = cbor2.dumps(cbor2.CBORTag(18, [protected, {4: b"test"}, None, b""]))
    expected = ("unverified", "test") if accepted else ("invalid", None)
    assert verify_sig(sig, bytes(32), InMemoryKeys()) == expected
