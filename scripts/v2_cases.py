# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Map corpus forms to observations. Unclassified descriptions and empty answers fail."""

import re

SUPPORT = {
    "P8/snapshot-recipient/materials.json",
    "P10/snapshot-authority/materials.json",
    "P10/snapshot-descriptors/ucd-17.0.0.json",
}
DELEGATED = {"P9/reader__first-and-second.json#0", "P9/reader__mixed.json#0"}

# A result can have multiple independently observable companions.
COMMON = """read_result answer read_stopped result nested_results stream_points items_plain
 lines_plain blob_set_plain fold_lines ranges charged projection compaction_result
 append_outcome whole_read_result failed_read_result later_read_result output_read_result
 repaired_copy_read_result verify proof proofs acceptance_result observed_length
 observed_digest holder whole_parity_findings empty_result_sha256 whole_item_classes
 whole_findings_sample whole_lines_order_positions lengths forward_end_result_sha256"""
OUTPUT_FILES = (
    "output_file",
    "result_file",
    "read_result_file",
    "repaired_copy_file",
    "value_file",
)
EXTRA = {
    "P7/admission.json": """claims labelling_debits reason positions opaque_indexes r19_indexes
 claims_before_keys claims_retracted usable_for_exclusion range_status p8_28_findings
 uncommitted_tail check_3_count final_span_covered committed_frames committed_counted_positions
 header_hex lineage_finding run_segments lineage ordinal segment_finding position finding
 signature_results count opaque_reason unopened_sealed fold_states subject stopped_positions
 decompressions reference_lookups unsupported_critical""",
    "P7/conformance__claim.json": "claim_hex length",
    "P8/p8-hmac-kat.json": "hmac_sha256",
    "P8/p8-key-schedule.json": "prk k_aead k_commit okm",
    "P8/xwing-kat.json": "pk ct ss recipient_key_id",
    "PF-stream/pf-example-bytes.json": "encoded_hex length",
    "PF-bundle/work.json": "stop child diagnostic_stage child_labelling_credits child_cryptographic_credits remaining distinct_reads",
    "PF-files/publication.json": "retain_both cleanup exchange_attempts_after_mismatch",
    "P11/admission.json": "finding generic_evidence_operations explicit_status step reason independent_step_13",
    "P11/manifest.json": "seq signer_names signer_cert_sha512 parent head hashes timestamp_imprint_sha512 timestamp",
    "P11/negative.json": "expect",
    "P10/snapshot-budget/cases.json": "requests verified missing blocks decoded_bytes",
    "P10/snapshot-descriptors/cases.json": "expected",
    "P10/snapshot-descriptors/physical/cases.json": "outcome requests withheld_attempts findings used failure served finding prefix_scan_rows matches honest_requests honest_served",
    "P10/snapshot-descriptors/shapes.json": "expected",
    "P10/snapshot-projection-fidelity/cases.json": "file_fold_digest visible whole strict_visible",
    "P10/snapshot-projection-fidelity/twins.json": "dataset_digest blank_positions",
    "P10/snapshot-publication/locator.json": "publication root_capacity_findings closing_item_findings file_framing_findings earlier_verified_extents",
    "P10/snapshot-query-evidence/cases.json": "expected",
    "P10/snapshot-query-evidence/invocations.json": "expected",
    "P10/snapshot-release-card/cases.json": "manifest dataset properties module reference_ranges reference_bytes",
}

# Positional tables put observation columns at the right.
TABLES = {
    "P10/snapshot-authority/cases.json": {
        "derivations": "integrity derivation reason",
        "checkpoints": "freshness reason",
        "combined": "integrity derivation freshness",
    },
    "P8/snapshot-recipient/cases.json": {
        "source": "visible suppressed",
        "output_candidates": "allowed",
        "private_queries": "outcome count",
        "visibility_reuse": "allowed",
        "cache": "allowed",
    },
    "P10/snapshot-native-layout/cases.json": {"certification": "status"},
    "P10/snapshot-shards/cases.json": {"scenarios": "outcome count"},
}


def select(case, fields):
    return {k: case[k] for k in fields.split() if k in case}


def grouped(name, doc):
    groups = doc.get("cases", doc)
    for group, fields in TABLES.get(name, {}).items():
        keys = fields.split()
        for i, row in enumerate(groups[group]):
            yield f"{group}/{i}", {}, dict(zip(keys, row[-len(keys) :], strict=True))
    if name == "P10/snapshot-descriptors/witnesses.json":
        for group, fields in {
            "entries": "expected",
            "postings": "expected",
            "labels": "key label",
            "scopes": "covers",
            "tokens": "tokens",
        }.items():
            rows = doc[group]
            for i, row in enumerate(rows if isinstance(rows, list) else [rows]):
                yield f"{group}/{i}", {}, select(row, fields)
    elif name == "P10/snapshot-native-layout/cases.json":
        for i, row in enumerate(doc["lookups"]):
            yield (
                f"lookups/{i}",
                {},
                {
                    "lookup_result": select(
                        row, "outcome id" if row["op"] == "lookup" else "outcome term"
                    )
                },
            )
        for group, queries in [
            ("queries", doc["queries"]),
            ("graph_scoped", doc["graph_scoped"]["queries"]),
        ]:
            for i, row in enumerate(queries):
                yield f"{group}/{i}", {}, select(row, "outcome rows partial")
        yield (
            "layout",
            {},
            select(
                doc,
                "dataset_digest pin dictionary graphs quads_spog manifest tiny_packings uint_boundaries",
            ),
        )
    elif name == "P10/snapshot-shards/cases.json":
        yield (
            "inventory",
            {},
            select(
                doc,
                "pins members rows empty blank_positions blank_queries graph_inventory",
            )
            | {"projected_rows": doc["join"]["projected_rows"]},
        )
    elif name == "P10/snapshot-publication/discovery.json":
        for group, value in doc.items():
            yield group, {}, {group: value}
    elif name not in TABLES:
        raise ValueError(f"{name}: unknown description form")


def observations(name, doc):
    if not isinstance(doc.get("cases"), list):
        yield from grouped(name, doc)
        return
    for i, row in enumerate(doc["cases"]):
        case = (
            dict(zip(doc["columns"], row, strict=True))
            if name == "P10/snapshot-budget/cases.json"
            else row
        )
        expected = select(case, COMMON) | select(case, EXTRA.get(name, ""))
        if name == "P11/manifest.json":
            expected["valid"] = True
        if case.get("capacity", {}).get("access") == "sparse" and "values" in case:
            expected["values"] = case["values"]
        for field in ("read_result", "answer", "read_stopped"):
            if field in expected and not re.fullmatch(
                r"(?:[0-9a-f]{2})+", expected[field]
            ):
                raise ValueError(f"{name}#{i}: invalid {field} encoding")
        if (
            name
            in (
                "P1/payload-reference.json",
                "P5/string-index.json",
                "P5/source-index.json",
                "P5/segment-summary.json",
            )
            and "capacities_read" in case
        ):
            for capacity in case["capacities_read"]:
                yield (
                    f"{i}/{capacity['access']}",
                    case | {"capacity": capacity},
                    expected.copy(),
                )
        elif name == "P10/snapshot-publication/locator.json":
            for access in doc["access"]:
                yield (
                    f"{i}/{access}",
                    case | {"capacity": {"access": access}},
                    expected.copy(),
                )
        else:
            yield str(i), case, expected
