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


def working_state(name, doc):
    """Bind each P12 operation to its own inputs, including paired files."""
    if name.endswith("/pair.json"):
        source, target = doc["cases"]
        inputs = {
            "input_file": source["input_file"],
            "successor_file": target["input_file"],
            "validator_file": doc["publisher_public_key"],
        }
        yield "pair", inputs, {"result": doc["result"]}
        for i, row in enumerate(doc["controls"]):
            yield f"controls/{i}", inputs, {"result": row["result"]}
    elif name.endswith("/boundaries.json"):
        for i, row in enumerate(doc["cases"]):
            yield str(i), row["proof"], select(row, "directory_digest result")
    elif name.endswith("/cases.json"):
        initial = doc["initial"]["input_file"]
        for i, row in enumerate(doc["cases"]):
            inputs = {
                "input_file": initial,
                "output_file": row["input_file"],
                "carrier_file": row["carrier"]["input_file"],
                "validator_file": "validator.bin",
            }
            yield (
                str(i),
                inputs,
                select(
                    row,
                    "request_digest manifest image directory decision_id receipt result",
                ),
            )
        for i, row in enumerate(doc["proofs"]):
            inputs = {
                "input_file": row.get("input_file", row["file"]),
                "state_file": row["file"],
            }
            yield (
                f"proofs/{i}",
                inputs,
                select(
                    row,
                    "decision_id coordinate bank generation page identifier chunk_bytes siblings result",
                ),
            )
        for i, row in enumerate(doc["incremental"]):
            inputs = {
                "input_file": initial,
                "updated_file": doc["cases"][0]["input_file"],
            }
            yield f"incremental/{i}", inputs, select(row, "before after changed_nodes")
    elif name.endswith("/controls.json"):
        for i, row in enumerate(doc["cases"]):
            source = row["input"]
            inputs = {"material_file": "cases.json"}
            if source.endswith(".gts"):
                inputs["input_file"] = source
            elif source.startswith("page-"):
                inputs["input_file"] = source + ".bin"
                inputs["state_file"] = "first.gts"
                if row["label"] == "wrong-decision":
                    inputs["alternate_file"] = "alternate.gts"
            elif source in ("first", "alternate"):
                inputs["input_file"] = source + ".gts"
                inputs["carrier_file"] = source + "-receipt.gts"
                inputs["validator_file"] = "validator.bin"
                if row["label"] in ("diverged", "alternate-request", "stale-writer"):
                    inputs["alternate_file"] = "alternate.gts"
            elif source == "private-1.gts-0":
                inputs["input_file"] = "private-1.gts"
            else:
                raise ValueError(f"{name}: unknown control source {source}")
            result = row["result"].copy()
            if "input_file" in result:
                inputs["output_file"] = result.pop("input_file")
                del result["sha256"]
            yield str(i), inputs, {"result": result}
    else:
        raise ValueError(f"{name}: unknown working state description")


def observations(name, doc):
    if name.startswith(("P12/working-state-evidence/", "P12/working-state-handoff/")):
        yield from working_state(name, doc)
        return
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
