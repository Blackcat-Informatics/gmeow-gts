# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Reconcile the two signed site views with the application grants of FX-112."""

import json
from hashlib import sha256, sha512
from pathlib import Path

import cbor2
import pytest
from blake3 import blake3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from gts.v2.budget import CRYPTOGRAPHIC, LABELLING, WorkBudget
from gts.v2.compaction import FileEnd
from gts.v2.content import ContentCapacity, _fold_content
from gts.v2.dictionary import Iri, TypedLiteral
from gts.v2.frame import decode_frame, encode_plain_frame
from gts.v2.header import decode_header
from gts.v2.range import RangeAccumulator
from gts.v2.read_result import (
    SECOND_ONLY,
    ReadDeclaration,
    _admit_declaration,
    encode_read_result,
)
from gts.v2.rows import QuadRow, decode_rows, encode_rows
from gts.v2.sealed import SealingInput, SegmentKey
from gts.v2.signatures import HeldKey, key_identifier, signature_message
from gts.v2.typed_file import file_result

ROOT = Path(__file__).resolve().parents[2] / "vectors/v2/examples"
CASES = json.loads((ROOT / "sites.json").read_bytes())["cases"]
NS = "urn:sites:"
PF = "https://w3id.org/gts/pf/files#"
RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
GRANTS = {
    "a": ("public", "T", "index.html", ["index.html", "style.css"]),
    "b": ("public", "T", "index.html", ["index.html", "style.css"]),
    "edit": ("editor", "U", "edit.wasm", ["edit.wasm"]),
    "admin": ("administrator", "V", "admin.wasm", ["admin.wasm"]),
    "off": ("disabled", "T", "off.txt", ["off.txt"]),
}


# Spellings of the component "index.html" that the guide rejects (§7.5): exact
# ASCII only, no percent escapes, dot segments or embedded separators.
PATH_ALIASES = {
    "path-case": b"Index.html",
    "path-escape": b"%69ndex.html",
    "path-dot": b"./index.html",
    "path-slash": b"index.html/",
}


def read(case, *, key=True, candidate=None):
    if candidate is None:
        data = (ROOT / case["input_file"]).read_bytes()
        public = (ROOT.parent / "P12/validator.bin").read_bytes()
    else:
        data, public = candidate
    assert len(data) == case["length"] <= 1 << 20
    assert sha256(data).hexdigest() == case["sha256"]
    held = HeldKey(key_identifier(2, public), 2, public)
    capacity = ContentCapacity(labelling_units=10**9, cryptographic_units=10**9)
    budget = WorkBudget(10**9, 10**9)
    claim = ReadDeclaration(
        readers=SECOND_ONLY,
        registry_version=3,
        trusted_keys=(held.key_id,),
        held_keys=(held,),
        profiles=((5, 11),),
    )
    sealing = SealingInput(
        (SegmentKey(*map(bytes.fromhex, case["segment_key"])),) if key else ()
    )
    admission = _admit_declaration(
        claim, capacity, budget=budget, sealing_input=sealing
    )
    result = _fold_content(data, admission, admission.wire(data), None)
    assert result.coverage.end == FileEnd.AT_AUTHENTICATED_COMMIT
    (segment,) = result.wire.segments
    assert segment.frames[-1].envelope.identifier.hex() == case["commit"]
    assert result.checks_run(5) == 11
    if candidate is not None:
        return result
    assert (budget.spent(LABELLING), budget.spent(CRYPTOGRAPHIC)) == (
        (83290, 806) if key else (75892, 640)
    )
    if key:
        expected = {
            "urn:sites:r1": "35bd56e347bc62d43af4851cf26b2fdc"
            "0f41bf85cdb56e49079e1ffaf0177746",
            "urn:sites:r2": "a1db2e70039e364fb14ecf3621bea5db"
            "6cd666b007c32174b320ccc920a7b884",
        }
        record = encode_read_result(
            claim, capacity, file_result(result, data, capacity)
        )
        assert (
            sha256(cbor2.dumps(record, canonical=True)).hexdigest()
            == expected[case["release_iri"]]
        )
    return result


def resolve(term, name, visible, recorded):
    references = [b.referent for b in visible if term(b.term) == name]
    if not references:
        if any(term(b.term) == name for b in recorded):
            raise PermissionError("inaccessible binding")
        raise LookupError("missing binding")
    (reference,) = references
    return reference


def project(case, result):
    if result.coverage.left_out or result.findings:
        raise PermissionError("unavailable selected state")
    view = result.fold.visible_dataset
    term = result.fold.terms.term
    values = {term(index): pair for index, pair in result.fold.values}
    graph = {}
    for row in view.lines:
        if isinstance(row, QuadRow) and row.graph is None:
            graph.setdefault((term(row.subject), term(row.predicate).text), set()).add(
                term(row.object)
            )

    def one(node, predicate):
        (value,) = graph[node, predicate]
        return value

    def text(node, name):
        value = one(node, NS + name)
        assert isinstance(value, TypedLiteral)
        assert value.datatype == "http://www.w3.org/2001/XMLSchema#string"
        return value.lexical

    def typed(node, predicate, kind):
        pair = values[one(node, predicate)]
        assert pair.kind == kind
        return pair.value

    def entry(node, parts, kind):
        assert one(node, PF + "kind") == Iri(PF + kind)
        tail = one(node, PF + "path")
        for expected in parts:
            assert typed(tail, RDF + "first", 5) == expected.encode(), "path mismatch"
            tail = one(tail, RDF + "rest")
        assert tail == Iri(RDF + "nil")

    blobs = {d.name: d.bytes() for d in view.blob_declarations if d.state == "complete"}

    def binding(node):
        return resolve(term, node, view.bindings, result.fold.records.bindings)

    staged = {}

    def asset(node):
        ref = binding(node)
        name = (ref.algorithm, ref.digest)
        if name not in blobs:
            raise LookupError("required bytes unavailable")
        raw = blobs[name]
        assert typed(node, NS + "algorithm", 2) == name[0] == 1
        assert typed(node, NS + "digest", 5) == ref.digest, "digest mismatch"
        assert typed(node, NS + "length", 2) == len(raw), "length mismatch"
        assert blake3(raw, derive_key_context="gts2 unit").digest() == ref.digest
        staged[name] = raw
        return text(node, "media"), raw, [[1, ref.digest.hex()], len(raw)]

    assert binding(Iri("urn:gts:op")).identifier.hex() == case["inert_descriptor"]
    draft = binding(Iri(NS + "private/draft"))
    assert blobs[draft.algorithm, draft.digest] == b"draft"
    release = Iri(case["release_iri"])
    assert graph[release, NS + "mount"] == {Iri(NS + "mount/" + s) for s in GRANTS}
    clients = {"T": b"static", "U": b"browser-edit", "V": b"browser-admin"}
    routes = []
    outputs = {}
    for site, (role, client, start, leaves) in GRANTS.items():
        mount = Iri(NS + "mount/" + site)
        root = Iri(NS + "root-" + site)
        assert text(mount, "origin") == site
        assert one(mount, NS + "root") == root
        assert one(mount, NS + "entry") == Iri(NS + site + "/" + start), (
            "invalid entry point"
        )
        assert text(mount, "request") == role
        assert one(mount, NS + "client") == Iri(NS + client), "client mismatch"
        assert asset(Iri(NS + client))[:2] == (
            "application/octet-stream",
            clients[client],
        )
        entry(root, [site], "Directory")
        files = [Iri(NS + site + "/" + leaf) for leaf in leaves]
        assert graph[mount, NS + "file"] == set(files)
        for leaf, node in zip(leaves, files, strict=True):
            entry(node, [site, leaf], "RegularFile")
            media, raw, pin = asset(node)
            if role == "disabled":
                assert (media, raw) == ("text/plain", b"disabled")
                continue
            url = f"https://{site}.example/{leaf}"
            assert (role, url) not in outputs
            outputs[role, url] = raw
            routes.append([role, url, node.text, media, pin])
    assert sum(map(len, staged.values())) <= 128
    assert routes == case["routes"], "route mismatch"
    return outputs


def test_isolated_site_update():
    first, second = (project(c, read(c)) for c in CASES)
    edit = ("editor", "https://edit.example/edit.wasm")
    assert first.pop(edit) == bytes.fromhex("0061736d0100000000020165")
    assert second.pop(edit) == bytes.fromhex("0061736d0100000000020166")
    assert (
        first
        == second
        == {
            ("public", "https://a.example/index.html"): b"<title>A</title>",
            ("public", "https://b.example/index.html"): b"<title>B</title>",
            ("public", "https://a.example/style.css"): b"body{}",
            ("public", "https://b.example/style.css"): b"body{}",
            ("administrator", "https://admin.example/admin.wasm"): bytes.fromhex(
                "0061736d010000000002016d"
            ),
        }
    )


def signed_candidate(case, change):
    """Rebuild one release with a single change and an independent test signer."""
    data = (ROOT / case["input_file"]).read_bytes()
    opener = decode_header(data)
    acc = RangeAccumulator(opener.identifier)
    head = opener.identifier
    prefix = bytearray(data[: opener.next_offset])
    at = opener.next_offset
    changed = False
    while at < len(data):
        frame = decode_frame(data, at, registry_version=3)
        kind = frame.frame_type
        if kind == 14:
            break
        content = cbor2.loads(frame.content)
        payload = bytes(frame.stored_payload)
        if kind == 6 and change in ("missing", "hidden"):
            bindings = cbor2.loads(payload)
            unit = blake3(b"browser-edit", derive_key_context="gts2 unit").digest()
            clients = [b for b in bindings if b[1] == [1, [1, unit]]]
            if clients:
                (client,) = clients
                if change == "missing":
                    bindings.remove(client)
                    content = [len(bindings)]
                    payload = cbor2.dumps(bindings)
                changed = True
        if (
            kind == 9
            and change == "external"
            and payload == bytes.fromhex("0061736d0100000000020166")
        ):
            kind, content, payload = 12, [[1, content[0]], len(payload), [1]], b""
            changed = True
        if isinstance(change, str) and change in PATH_ALIASES:
            # Replace the stored component bytes; one copy serves every mount.
            original = cbor2.dumps(b"index.html")
            if original in payload:
                payload = payload.replace(original, cbor2.dumps(PATH_ALIASES[change]))
                changed = True
        if kind == 2 and isinstance(change, tuple):
            # The public dictionary of this fixture assigns one ID per term.
            pool = read(case).fold.terms
            subject, predicate, source, field = (
                pool.lookup(Iri(NS + name)) for name in change
            )
            rows = list(decode_rows(2, frame.content, payload, registry_version=3).rows)
            (original,) = (
                r for r in rows if (r.subject, r.predicate) == (subject, predicate)
            )
            (replacement,) = (
                r.object for r in rows if (r.subject, r.predicate) == (source, field)
            )
            assert replacement != original.object
            rows[rows.index(original)] = QuadRow(subject, predicate, replacement)
            kind, content, payload = encode_rows(rows)
            changed = True
        if payload != frame.stored_payload:
            encoded = encode_plain_frame(head, kind, content, payload)
            head = decode_frame(encoded, registry_version=3).identifier
        else:
            # Preserve sealed ciphertext, ordinal and identity fields exactly.
            envelope = cbor2.loads(data[at : frame.next_offset])
            head = frame.computed_identifier(head)
            envelope[-2] = head
            encoded = cbor2.dumps(envelope)
        prefix.extend(encoded)
        acc.append(head)
        at = frame.next_offset
    assert changed and frame.identifier.hex() == case["commit"]
    if change == "hidden":
        suppression = encode_plain_frame(head, 7, [1], cbor2.dumps([[8, client]]))
        prefix.extend(suppression)
        head = decode_frame(suppression, registry_version=3).identifier
        acc.append(head)
    root = acc.root()
    commit = encode_plain_frame(head, 14, [root.count - 1, root.digest], b"")
    identifier = decode_frame(commit, registry_version=3).identifier
    ml, ed = MLDSA65PrivateKey.generate(), Ed25519PrivateKey.generate()
    public = ml.public_key().public_bytes_raw() + ed.public_key().public_bytes_raw()
    signer = key_identifier(2, public)
    subject = signature_message(2, signer, opener.identifier, identifier)
    context = b"COMPSIG-MLDSA65-Ed25519-SHA512"
    message = (
        b"CompositeAlgorithmSignatures2025" + context + b"\0" + sha512(subject).digest()
    )
    signatures = [[2, signer, ml.sign(message, context) + ed.sign(message)]]
    raw = bytes(prefix) + commit[:-1] + cbor2.dumps(signatures)
    changed = dict(
        case, length=len(raw), sha256=sha256(raw).hexdigest(), commit=identifier.hex()
    )
    return changed, raw, public


@pytest.mark.parametrize(
    ("change", "error", "reason"),
    [
        ("hidden", PermissionError, "inaccessible binding"),
        ("missing", LookupError, "missing binding"),
        ("external", LookupError, "required bytes unavailable"),
        (
            ("mount/edit", "entry", "mount/edit", "root"),
            AssertionError,
            "invalid entry point",
        ),
        (
            ("mount/edit", "entry", "mount/b", "entry"),
            AssertionError,
            "invalid entry point",
        ),
        (
            ("mount/edit", "client", "mount/admin", "client"),
            AssertionError,
            "client mismatch",
        ),
        (
            ("edit/edit.wasm", "digest", "admin/admin.wasm", "digest"),
            AssertionError,
            "digest mismatch",
        ),
        (
            ("edit/edit.wasm", "length", "a/index.html", "length"),
            AssertionError,
            "length mismatch",
        ),
        ("path-case", AssertionError, "path mismatch"),
        ("path-escape", AssertionError, "path mismatch"),
        ("path-dot", AssertionError, "path mismatch"),
        ("path-slash", AssertionError, "path mismatch"),
        (
            ("edit/edit.wasm", "media", "a/index.html", "media"),
            AssertionError,
            "route mismatch",
        ),
    ],
)
def test_invalid_candidate_blocks_the_entire_update(change, error, reason):
    active = project(CASES[0], read(CASES[0]))
    changed, raw, public = signed_candidate(CASES[1], change)
    result = read(changed, candidate=(raw, public))
    assert not result.findings
    with pytest.raises(error, match=reason):
        active = project(changed, result)
    assert active["editor", "https://edit.example/edit.wasm"].endswith(b"e")


def test_unavailable_view_and_binding_classification():
    case = CASES[0]
    missing = read(case, key=False)
    (finding,) = missing.findings
    assert (finding.code, finding.position, finding.count) == (
        "segment_key_not_held",
        22,
        5,
    )
    with pytest.raises(PermissionError, match="unavailable selected state"):
        project(case, missing)
    fold = read(case).fold
    client = Iri(NS + "U")
    term = fold.terms.term
    visible = {b for b in fold.visible_dataset.bindings if term(b.term) != client}
    with pytest.raises(PermissionError, match="inaccessible binding"):
        resolve(term, client, visible, fold.records.bindings)
    with pytest.raises(LookupError, match="missing binding"):
        resolve(term, client, visible, visible)


def test_public_output_allowlist_per_audience():
    """Each audience gets exactly its listed URLs; the disabled origin gets none."""
    outputs = project(CASES[0], read(CASES[0]))
    by_role: dict[str, set[str]] = {}
    for role, url in outputs:
        by_role.setdefault(role, set()).add(url)
    assert by_role == {
        "public": {
            "https://a.example/index.html",
            "https://a.example/style.css",
            "https://b.example/index.html",
            "https://b.example/style.css",
        },
        "editor": {"https://edit.example/edit.wasm"},
        "administrator": {"https://admin.example/admin.wasm"},
    }
    assert not any("off" in url for _, url in outputs)
