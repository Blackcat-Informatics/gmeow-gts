# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Reference host admission for the FX-112 site fixtures.

`project()` is the reference host check of the application for the two signed site
releases and their negative release. It decides which routes reach the browser, and it
is the check described in section 7.5 of the applications guide. That admission is kept
in the application. It is not engine admission, and no code for it belongs under
`python/src`.

`project()` takes a read result that the engine has already produced and checks the
application grants against it.
"""

import json
from pathlib import Path

from blake3 import blake3

from gts.v2.dictionary import Iri, TypedLiteral
from gts.v2.rows import QuadRow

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


def require(condition, message=""):
    """Raise AssertionError when a check fails; unlike assert, it survives python -O."""
    if not condition:
        raise AssertionError(message)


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
        require(isinstance(value, TypedLiteral))
        require(value.datatype == "http://www.w3.org/2001/XMLSchema#string")
        return value.lexical

    def typed(node, predicate, kind):
        pair = values[one(node, predicate)]
        require(pair.kind == kind)
        return pair.value

    def entry(node, parts, kind):
        require(one(node, PF + "kind") == Iri(PF + kind))
        tail = one(node, PF + "path")
        for expected in parts:
            require(typed(tail, RDF + "first", 5) == expected.encode(), "path mismatch")
            tail = one(tail, RDF + "rest")
        require(tail == Iri(RDF + "nil"))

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
        require(typed(node, NS + "algorithm", 2) == name[0] == 1)
        require(typed(node, NS + "digest", 5) == ref.digest, "digest mismatch")
        require(typed(node, NS + "length", 2) == len(raw), "length mismatch")
        require(blake3(raw, derive_key_context="gts2 unit").digest() == ref.digest)
        staged[name] = raw
        return text(node, "media"), raw, [[1, ref.digest.hex()], len(raw)]

    require(binding(Iri("urn:gts:op")).identifier.hex() == case["inert_descriptor"])
    draft = binding(Iri(NS + "private/draft"))
    require(blobs[draft.algorithm, draft.digest] == b"draft")
    release = Iri(case["release_iri"])
    require(graph[release, NS + "mount"] == {Iri(NS + "mount/" + s) for s in GRANTS})
    claims = {}
    for mount in graph[release, NS + "mount"]:
        claims.setdefault(text(mount, "origin"), []).append(mount.text)
    for origin, mounts in claims.items():
        if len(mounts) > 1:
            names = ", ".join(sorted(mounts))
            raise AssertionError(f"conflicting mount: origin {origin} in {names}")
    clients = {"T": b"static", "U": b"browser-edit", "V": b"browser-admin"}
    routes = []
    outputs = {}
    for site, (role, client, start, leaves) in GRANTS.items():
        mount = Iri(NS + "mount/" + site)
        root = Iri(NS + "root-" + site)
        require(text(mount, "origin") == site)
        require(one(mount, NS + "root") == root)
        require(
            one(mount, NS + "entry") == Iri(NS + site + "/" + start),
            "invalid entry point",
        )
        require(text(mount, "request") == role)
        require(one(mount, NS + "client") == Iri(NS + client), "client mismatch")
        require(
            asset(Iri(NS + client))[:2]
            == (
                "application/octet-stream",
                clients[client],
            )
        )
        entry(root, [site], "Directory")
        files = [Iri(NS + site + "/" + leaf) for leaf in leaves]
        require(graph[mount, NS + "file"] == set(files))
        for leaf, node in zip(leaves, files, strict=True):
            entry(node, [site, leaf], "RegularFile")
            media, raw, pin = asset(node)
            if role == "disabled":
                require((media, raw) == ("text/plain", b"disabled"))
                continue
            url = f"https://{site}.example/{leaf}"
            require((role, url) not in outputs)
            outputs[role, url] = raw
            routes.append([role, url, node.text, media, pin])
    require(sum(map(len, staged.values())) <= 128)
    require(routes == case["routes"], "route mismatch")
    return outputs
