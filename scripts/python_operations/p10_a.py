# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P10 observations of authority, budget, descriptors and query evidence.

The snapshot readers and evaluators live in the Python tests and generator scripts
(`python/tests`, `python/scripts`); this module calls them without copying their logic.
"""

import sys
from dataclasses import replace

import check_v2_conformance as suite

from . import NotComputed

PYTHON = suite.ROOT.parents[1] / "python"
ROOT = suite.ROOT


def _modules():
    """Import the snapshot helpers of the Python project, once."""
    for path in (PYTHON / "tests", PYTHON / "scripts"):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))
    import _descriptor_evaluator
    import gen_snapshot_descriptor_vectors
    import test_snapshot_authority
    import test_snapshot_budget
    import test_snapshot_descriptor_corpus
    import test_snapshot_descriptor_vectors
    import test_snapshot_query_evidence

    return {
        "evaluator": _descriptor_evaluator,
        "labels": gen_snapshot_descriptor_vectors,
        "authority": test_snapshot_authority,
        "budget": test_snapshot_budget,
        "corpus": test_snapshot_descriptor_corpus,
        "vectors": test_snapshot_descriptor_vectors,
        "evidence": test_snapshot_query_evidence,
    }


_CACHE = {}


def _m():
    if not _CACHE:
        _CACHE.update(_modules())
        _CACHE["statements"] = _CACHE["authority"].statements.__wrapped__()
    return _CACHE


def _index(job):
    return job["id"].rpartition("#")[2]


def _select(job, got):
    """Keep the job's fields; a field the computation lacks is a defect, never silent."""
    return {name: got[name] for name in job["fields"]}


# P10/snapshot-authority/cases.json


def _derivation(m, row):
    return m["authority"].derivation(row, m["statements"])


def _freshness(m, row):
    return m["authority"].freshness(row, m["statements"])


def authority(job, expected, doc, corpus):
    m = _m()
    group, _, number = _index(job).partition("/")
    row = m["authority"].V["cases"][group][int(number)]
    if group == "derivations":
        integrity, derived, reason = _derivation(m, row)
        return {"integrity": integrity, "derivation": derived, "reason": reason}
    if group == "checkpoints":
        freshness, reason = _freshness(m, row)
        return {"freshness": freshness, "reason": reason}
    _, claim, checkpoint, *_ = row
    cases = m["authority"].V["cases"]
    d = next(r for r in cases["derivations"] if r[0] == claim)
    c = next(r for r in cases["checkpoints"] if r[0] == checkpoint)
    integrity, derived, _ = _derivation(m, d)
    return {
        "integrity": integrity,
        "derivation": derived,
        "freshness": _freshness(m, c)[0],
    }


# P10/snapshot-budget/cases.json


def budget(job, expected, doc, corpus):
    m = _m()["budget"]
    data = (m.OUT / "standalone.bin").read_bytes()
    pin = bytes.fromhex(m.CASES["publication"])
    ranges = m.CASES["ranges"]
    close_at = ranges["close"][0]
    saved = m.Catalog.from_segment(m.holder(data), close_at, data[close_at:], pin)
    manifest = saved.default.manifest
    cached_leaf = m.manifest_leaf(m.holder(data), manifest)
    _, initial, limits, *_ = m.CASES["cases"][int(_index(job))]
    source = m.holder(data, replace(m.BOUNDS, **limits))
    evidence = []
    pending = "close"
    missing = None
    try:
        catalog = m.Catalog.open(source, pin) if initial == "cold" else saved
        evidence.append("publication")
        pending = "manifest"
        loc = catalog.default.manifest
        leaf = cached_leaf if initial == "cached" else m.manifest_leaf(source, loc)
        evidence.append("manifest")
        pending = "leaf"
        dec = leaf.read(source, m.BLOCK)
        dec.record(3)
        dec.uint(minimum=3, maximum=3)
        dec.uint(minimum=2, maximum=2)
        dec.record(1)
        dec.record(4)
        [dec.uint() for _ in range(4)]
        evidence.append("leaf")
    except m.DiscoveryError as err:
        if str(err) != "capacity":
            raise
        missing = pending
    names = {tuple(v): k for k, v in ranges.items()}
    return {
        "requests": [names[r] for r in source.trace],
        "verified": evidence,
        "missing": missing,
        "blocks": source.blocks,
        "decoded_bytes": source.decoded_bytes,
    }


# P10/snapshot-descriptors/cases.json


def descriptor_cases(job, expected, doc, corpus):
    m = _m()
    case = doc["cases"][int(_index(job))]
    return {"expected": m["evaluator"].evaluate(case, doc["bindings"])}


# P10/snapshot-descriptors/shapes.json


def shapes(job, expected, doc, corpus):
    m = _m()["corpus"]
    case = doc["cases"][int(_index(job))]
    try:
        return {"expected": m.run_shape(case)}
    except m.Structure as failure:
        return {"expected": f"structure:{failure}"}


# P10/snapshot-descriptors/witnesses.json


def witnesses(job, expected, doc, corpus):
    gen = _m()["labels"]
    group, _, number = _index(job).partition("/")
    rows = doc[group]
    row = rows[int(number)] if isinstance(rows, list) else rows
    if group == "entries":
        pairs = [tuple(pair) for pair in row["input"]]
        return {"expected": gen.label_entries(pairs)}
    if group == "postings":
        literals = [tuple(pair) for pair in row["input"]]
        return {"expected": gen.postings_from(literals)}
    if group == "labels":
        label, key = gen.label_form(row["input"])
        return {"label": label, "key": key}
    if group == "scopes":
        return {"covers": gen.scope_covers(row["scope"])}
    return {"tokens": gen.tokens(row["input"])}


# P10/snapshot-descriptors/physical/cases.json

ROWS = ["r1", "r2"]


def _advisory(attested):
    return {
        "id": "D1",
        "kind": 1,
        "revision": 1,
        "requirement": 2,
        "serves": [2],
        "coverage": 1,
        "binding": "current",
        "payload": "ok",
        "verified": False,
        "attested": attested,
        "candidates": ["r1"],
        "witnesses": [],
        "covers_query": True,
    }


def _label_query(m, descriptor, bindings, invocation, **fields):
    return m["evaluator"].evaluate(
        {
            "binding": "current",
            "descriptors": [descriptor],
            "query": {"class": "label_lookup"},
            "invocation": invocation,
            "core": "complete",
            "core_rows": ROWS,
            "disabled": [],
            **fields,
        },
        bindings,
    )


def _lookup_label(m, segment, key, withheld=frozenset()):
    """Run a label lookup to its payload. Return outcome, source and withheld attempts."""
    v = m["vectors"]
    reader, source, manifest = v.opened(segment, withheld=withheld)
    try:
        found = reader.lookup(v.pin(segment)["offset"], manifest, bytes(key))
        if found is None:
            return "absent", source
        reader.payload(*found)
    except v.Withheld:
        return "incomplete", source
    return "exact", source


def _certified(m, segment):
    c = m["corpus"]
    reader, _, manifest = c.opened(segment)
    return c.certificate_for(reader, c.pin(segment)["offset"], manifest)


def _discover(m, segment, served, certificate, **opening):
    """Discover a class. Return matches, or the Structure or Incomplete that stopped it."""
    c = m["corpus"]
    reader, source, manifest = c.opened(segment, **opening)
    try:
        found = c.discover(
            reader, c.pin(segment)["offset"], manifest, served, certificate
        )
    except (c.Structure, c.Incomplete) as stop:
        return stop, source, reader
    return found, source, reader


def _first_leaf(m, segment, key=None):
    c = m["corpus"]
    return next(
        offset
        for offset, frame in c.enumerate_frames(c.load(segment)).items()
        if frame["role"] == 2
        and frame["body"][0] == 4
        and frame["body"][1] == 0
        and (key is None or any(bytes(k) == key for k, _ in frame["body"][2]))
    )


def _verdict(m, found):
    if isinstance(found, m["corpus"].Structure):
        return "failed"
    if isinstance(found, m["corpus"].Incomplete):
        return "incomplete"
    return "exact" if found else "absent"


def physical(job, expected, doc, corpus):
    m = _m()
    c = m["corpus"]
    case = doc["cases"][int(_index(job))]
    segment = case["segment"]
    name = case["name"]
    got = {}
    if name.startswith("packing-"):
        outcome, source = _lookup_label(m, segment, case["key"])
        got = {"outcome": outcome, "requests": source.requests}
    elif name == "withheld-catalog":
        withheld = c.withheld_catalog(segment)
        outcome, source = _lookup_label(m, segment, case["key"], withheld)
        got = {
            "outcome": outcome,
            "requests": source.requests,
            "withheld_attempts": source.withheld_attempts,
        }
    elif name == "core-scan-fallback":
        family = case["family"]
        served = dict(c.opened(segment)[2][6])[family][1]
        reader, source, manifest = c.opened(
            segment, withheld=c.withheld_catalog(segment)
        )
        rows = dict(manifest[6])[family][1]
        got = {
            "outcome": "exact" if rows == served else "mismatch",
            "requests": source.requests,
        }
    elif name == "absence-below-first-minimum":
        outcome, source = _lookup_label(m, segment, case["key"])
        got = {"outcome": outcome, "requests": source.requests}
    elif name in (
        "pruning-assertion-matches",
        "stale-binding-manifest",
        "stale-binding-source",
        "stale-binding-kind",
        "stale-binding-payload",
    ):
        selected = case["binding"]
        authority = case["authority"]
        payload = authority.get("payload", c.LABEL_PAYLOAD)
        attested = (
            authority["binding"] == selected
            and c.pin(authority["segment"])["digest"] == c.pin(segment)["digest"]
            and payload == c.LABEL_PAYLOAD
            and (authority.get("kind", 1), authority.get("revision", 1)) == (1, 1)
        )
        snapshot = {**selected, "manifest": c.pin(segment)["digest"]}
        result = _label_query(
            m, _advisory(attested), {"current": snapshot}, "accelerator"
        )
        got = {k: result[k] for k in ("outcome", "findings", "used")}
    elif name == "withheld-payload":
        probe, _, manifest = c.opened(segment)
        leaf, target = probe.lookup(
            c.pin(segment)["offset"], manifest, bytes(case["key"])
        )
        payload_offset = leaf - target[3][1]
        outcome, source = _lookup_label(
            m, segment, case["key"], frozenset({payload_offset})
        )
        got = {
            "outcome": outcome,
            "requests": source.requests,
            "withheld_attempts": source.withheld_attempts,
        }
    elif name == "clear-bit-with-certificate":
        found, source, _ = _discover(m, segment, case["served"], _certified(m, segment))
        got = {
            "outcome": _verdict(m, found),
            "requests": source.requests,
            "served": case["served"],
        }
    elif name == "clear-bit-verified-locally":
        found, source, _ = _discover(m, segment, case["served"], None)
        got = {
            "outcome": _verdict(m, found),
            "requests": source.requests,
            "served": case["served"],
        }
    elif name == "clear-bit-uncertified-over-budget":
        found, _, _ = _discover(
            m, segment, case["served"], None, limit=case["request_limit"]
        )
        got = {
            "outcome": _verdict(m, found),
            "served": case["served"],
            "finding": "certification" if len(found.args) == 1 else found.args[1],
        }
    elif name == "uncertified-withheld-page":
        found, source, _ = _discover(
            m,
            segment,
            case["served"],
            None,
            withheld=frozenset({_first_leaf(m, segment)}),
        )
        got = {
            "outcome": _verdict(m, found),
            "requests": source.requests,
            "withheld_attempts": source.withheld_attempts,
            "served": case["served"],
            "finding": found.args[1],
        }
    elif name == "withheld-page-accelerator-and-required":
        withheld = frozenset({_first_leaf(m, segment, bytes(case["key"]))})
        advisory = {**_advisory(False), "coverage": 2, "verified": True}
        advisory["covers_query"] = False
        advisory["candidates"] = []
        binding = {"current": {"binding": "current"}}
        outcome, _ = _lookup_label(m, segment, case["key"], withheld)
        found, _, _ = _discover(m, segment, case["served"], None, withheld=withheld)
        discovery = found.args[1] if isinstance(found, c.Incomplete) else None
        if outcome == "incomplete":
            _label_query(m, {**advisory, "withheld": True}, binding, "accelerator")
        required = _label_query(m, advisory, binding, "required", discovery=discovery)
        got = {"outcome": required["outcome"], "served": case["served"]}
    elif name in ("set-bit-with-certificate",):
        found, source, _ = _discover(m, segment, case["served"], _certified(m, segment))
        got = {
            "outcome": _verdict(m, found),
            "requests": source.requests,
            "served": case["served"],
            "matches": len(found),
        }
    elif name == "set-bit-uncertified-exact-budget":
        found, source, _ = _discover(
            m, segment, case["served"], None, limit=case["request_limit"]
        )
        got = {
            "outcome": _verdict(m, found),
            "requests": source.requests,
            "served": case["served"],
            "matches": len(found),
        }
    elif name == "fence-valid-neighbour":
        found, _, _ = _discover(m, segment, case["served"], _certified(m, segment))
        got = {
            "outcome": _verdict(m, found),
            "served": case["served"],
            "matches": len(found),
        }
    elif name == "certificate-of-another-catalog-not-used":
        foreign = _certified(m, case["certificate_segment"])
        found, _, _ = _discover(m, segment, case["served"], foreign)
        honest, source, _ = _discover(
            m, case["honest_segment"], case["honest_served"], foreign
        )
        got = {
            "outcome": _verdict(m, found),
            "failure": str(found),
            "served": case["served"],
            "honest_requests": source.requests,
            "honest_served": case["honest_served"],
        }
        if honest != []:
            raise ValueError(
                f"{name}: the foreign certificate changed the honest result"
            )
    elif name == "catalog-agrees":
        outcomes = [
            _certified(m, s) for s in ("segment.bin", "segment-single-leaf.bin")
        ]
        got = {
            "outcome": (
                "exact"
                if all(isinstance(o, c.Certification) for o in outcomes)
                else "failed"
            )
        }
    elif "failure" in case:
        # A catalog that fails certification: the failure is kept for every bit.
        certificate = _certified(m, segment)
        if not isinstance(certificate, c.Structure):
            got = {"outcome": "exact", "failure": None}
        else:
            got = {"outcome": "failed", "failure": str(certificate)}
        if "served" in case:
            got["served"] = case["served"]
            if isinstance(certificate, c.Structure):
                found, _, _ = _discover(m, segment, case["served"], certificate)
                if str(found) != got["failure"]:
                    raise ValueError(f"{name}: discovery lost the failed certification")
            if name in (
                "omitted-secondary-with-clear-bit",
                "partial-secondary-with-set-bit",
            ):
                reader, _, manifest = c.opened(segment)
                scan = reader.prefix_scan(
                    c.pin(segment)["offset"],
                    manifest,
                    bytes([c.SECONDARY, case["served"]]),
                )
                got["prefix_scan_rows"] = len(scan)
    else:
        raise NotComputed(f"physical case {name!r} has no observer")
    return _select(job, got)


# P10/snapshot-query-evidence/cases.json


def query_evidence(job, expected, doc, corpus):
    m = _m()["evidence"]
    case = doc["cases"][int(_index(job))]
    got = m.outcome(case, doc["snapshots"])
    for key in ("solutions", "undecided"):
        if key in got:
            got[key] = m.canonical(got[key])
    if "witnesses" in got:
        got["witnesses"] = sorted(
            got["witnesses"], key=lambda w: m.json.dumps(w, sort_keys=True)
        )
    return {"expected": got}


# P10/snapshot-query-evidence/invocations.json

PUBLICATION = "committed by a closing segment and its verified root (QS-4)"
PUBLICATION_FILES = {"standalone": "standalone.bin", "after_append": "competing.bin"}


def invocations(job, expected, doc, corpus):
    m = _m()
    case = doc["cases"][int(_index(job))]
    if "transport" in case:
        return _publication_row(m, case)
    cases = m["authority"].V["cases"]
    inputs = case["inputs"]
    kind, label = case["row"].split("/")
    if kind == "derivations":
        row = [
            label,
            inputs["snapshot"],
            inputs["attestation"],
            inputs["request_local_check"],
        ]
        integrity, derived, reason = _derivation(m, row)
        return {
            "expected": {
                "integrity": integrity,
                "derivation": derived,
                "reason": reason,
            }
        }
    if kind == "checkpoints":
        row = [label, inputs["state"], inputs["selected_release"], inputs["records"]]
        freshness, reason = _freshness(m, row)
        return {"expected": {"freshness": freshness, "reason": reason}}

    def named(group, reference):
        return next(r for r in cases[group] if r[0] == reference.split("/")[1])

    integrity, derived, _ = _derivation(m, named("derivations", inputs["derivation"]))
    freshness, _ = _freshness(m, named("checkpoints", inputs["checkpoint"]))
    return {
        "expected": {
            "integrity": integrity,
            "derivation": derived,
            "freshness": freshness,
        }
    }


def _publication_row(m, case):
    """Discover the publication of the case's file; name it when the reads agree."""
    from _snapshot_publication import Catalog, Selector, discover
    from gen_snapshot_publication import holder, read_source, source_file

    name = case["source_row"]["case"]
    publication = ROOT / "P10/snapshot-publication"
    data = (publication / PUBLICATION_FILES[name]).read_bytes()
    # The file's own closing segment names the publication that the discovery must find.
    pin = Catalog.open(holder(data)).publication
    selector = Selector("state", read_source(source_file()).state)
    source = holder(data)
    found = discover(source, selector, publication=pin)
    transport = case["transport"]
    agrees = (
        found is not None
        and found.binding.manifest.digest.hex() == transport["manifest"]
        and source.trace == [tuple(r) for r in transport["ranges"]]
        and len(source.trace) == transport["requests"]
    )
    return {"expected": {"publication": PUBLICATION if agrees else "not established"}}


ENTRIES = {
    "P10/snapshot-authority/cases.json": authority,
    "P10/snapshot-budget/cases.json": budget,
    "P10/snapshot-descriptors/cases.json": descriptor_cases,
    "P10/snapshot-descriptors/physical/cases.json": physical,
    "P10/snapshot-descriptors/shapes.json": shapes,
    "P10/snapshot-descriptors/witnesses.json": witnesses,
    "P10/snapshot-query-evidence/cases.json": query_evidence,
    "P10/snapshot-query-evidence/invocations.json": invocations,
}


def _paged(job, expected, doc, corpus):
    raise NotComputed(
        "the Python implementation has no paged descriptor reader or evaluator"
    )


ENTRIES["P10/paged-descriptors.json"] = _paged
