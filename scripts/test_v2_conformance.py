# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Check selection and rejection boundaries of the v2 record comparator."""

import hashlib
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

import check_v2_conformance as suite


def reports(jobs):
    for job, expected in jobs.values():
        row = {key: job[key] for key in ("id", "suite_sha256", "input_sha256")}
        yield row | expected


def matches(jobs, rows):
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        return suite.compare(jobs, (json.dumps(row) for row in rows))


class ComparisonTests(unittest.TestCase):
    def test_same_bytes_different_claim_and_key(self):
        jobs, _ = suite.plan(suite.ROOT, "P7/read__sealed-snapshot.json")
        rows = list(reports(jobs))
        self.assertEqual(len(rows), 4)
        self.assertEqual(len({row["input_sha256"] for row in rows}), 1)
        self.assertTrue(matches(jobs, reversed(rows)))
        self.assertFalse(matches(jobs, rows[:-1]))
        with self.assertRaisesRegex(ValueError, "repeated case"):
            matches(jobs, rows + [rows[0]])
        rows[1]["read_result"] = rows[0]["read_result"]
        self.assertFalse(matches(jobs, rows))

    def test_wrong_revision_or_input(self):
        jobs, _ = suite.plan(suite.ROOT, "P7/read__minimal.json")
        for field in ("suite_sha256", "input_sha256"):
            row = next(reports(jobs))
            row[field] = "0" * 64
            self.assertFalse(matches(jobs, [row]))

    def test_missing_companion_despite_matching_primary(self):
        for entry, field in [
            ("PF-bundle/bundle-read-order.json", "nested_results"),
            ("P7/idx-unit-recipe-and-blob.json", "values"),
            ("P7/idx-true-offsets.json", "items_plain"),
            ("P7/resync-stream-end-declared.json", "stream_points"),
        ]:
            with self.subTest(entry=entry):
                jobs, _ = suite.plan(suite.ROOT, entry)
                rows = list(reports(jobs))
                del next(row for row in rows if field in row)[field]
                self.assertFalse(matches(jobs, rows))

    def test_stop_cannot_be_replaced_by_a_success_record(self):
        jobs, _ = suite.plan(suite.ROOT, "P3/labelling-limit-guaranteed.json")
        rows = list(reports(jobs))
        rows[0]["read_result"] = rows[0].pop("read_stopped")
        self.assertFalse(matches(jobs, rows))

    def test_p9_delegates_the_implementations_own_bytes(self):
        jobs, _ = suite.plan(suite.ROOT, "P9/reader__mixed.json")
        row = next(reports(jobs))
        row["first_generation_result"] = "81ff"
        self.assertFalse(matches(jobs, [row]))
        row["read_result"] = row["read_result"][:174] + "4281ff"
        self.assertTrue(matches(jobs, [row]))
        row["read_result"] = row["read_result"][:174] + "580281ff"
        self.assertFalse(matches(jobs, [row]))

    def test_every_job_has_a_comparable_observation(self):
        jobs, _ = suite.plan(suite.ROOT)

        def controls():
            for row in reports(jobs):
                if row["id"] in suite.DELEGATED:
                    row["first_generation_result"] = row["read_result"][178:]
                yield row

        self.assertTrue(matches(jobs, controls()))

    def test_both_capacities_and_file_outputs_are_required(self):
        jobs, _ = suite.plan(suite.ROOT, "P5/source-index.json")
        self.assertEqual(
            {job["access"] for job, _ in jobs.values()}, {"whole", "forward"}
        )
        self.assertFalse(
            matches(
                jobs, [r for r in reports(jobs) if not r["id"].endswith("/forward")]
            )
        )
        jobs, _ = suite.plan(suite.ROOT, "P12/publication.json")
        rows = list(reports(jobs))
        self.assertEqual(
            rows[0]["output_sha256"],
            hashlib.sha256((suite.ROOT / "P12/clear-1.gts").read_bytes()).hexdigest(),
        )
        del rows[0]["output_sha256"]
        self.assertFalse(matches(jobs, rows))

    def test_focused_snapshot_verifies_shared_materials(self):
        from unittest.mock import patch

        original = suite.Corpus.source

        def missing(corpus, path):
            if path == "P8/snapshot-recipient/materials.json":
                return None
            return original(corpus, path)

        with (
            patch.object(suite.Corpus, "source", missing),
            self.assertRaisesRegex(ValueError, "materials.json"),
        ):
            suite.plan(suite.ROOT, "P8/snapshot-recipient/cases.json", verify=True)

    def test_derived_carrier_and_cut(self):
        jobs, _ = suite.plan(suite.ROOT, "P11/negative.json", verify=True)
        self.assertTrue(
            any(
                "carrier" in job["recipe"]
                for job, _ in jobs.values()
                if "recipe" in job
            )
        )
        corpus = suite.Corpus(suite.ROOT, suite.manifest(suite.ROOT)[1])
        with self.assertRaisesRegex(ValueError, "invalid slice"):
            corpus.derive("P7/read__minimal.bin", {"slices": [[0, 2**64]]})

    def test_duplicate_fields_and_empty_selection(self):
        jobs, _ = suite.plan(suite.ROOT, "P7/read__minimal.json")
        with self.assertRaisesRegex(ValueError, "duplicate field"):
            suite.compare(jobs, ['{"id":"one","id":"two"}'])
        with self.assertRaisesRegex(ValueError, "no comparable"):
            suite.plan(suite.ROOT, "P8/snapshot-recipient/materials.json")


if __name__ == "__main__":
    unittest.main()
