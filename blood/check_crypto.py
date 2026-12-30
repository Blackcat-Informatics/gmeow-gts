# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

"""Run two independent checks of each shared P6 and P8 example."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

SIGNATURES = (
    "sig-record-valid",
    "composite-honest",
    "composite-hedged",
    "composite-ed25519-zeroed",
    "proc-case-5",
    "proc-case-6",
    "proc-case-7",
    "proc-case-8",
    "proc-case-9",
    "proc-case-10",
    "proc-case-11",
    "proc-case-13",
    "proc-case-12",
    "composite-length-3372",
    "composite-length-3374",
    "composite-key-1983",
    "composite-key-1985",
    "key-length-short",
    "proc-lengths-key-first",
    "proc-length-before-policy",
    "proc-value-length",
    "proc-case-14",
    "composite-ed25519-key-only",
    "proc-unknown-algorithm",
    "proc-unknown-algorithm-long",
    "reg-unknown-algorithm-version",
    "proc-key-not-held",
    "key-trusted-not-held",
    "composite-key-mismatch-ed25519",
    "proc-key-mismatch",
    "key-mismatch-algorithm",
    "key-mismatch-bytes",
    "subject-relabel-algorithm",
    "proc-mismatch-before-length",
    "key-mismatch-two-entries",
    "auth-commit-malformed",
    "parity-transparent-not-bool-signed",
    "composite-both",
    "composite-classical-nonce",
    "composite-classical-scalar",
    "composite-classical-small-order",
    "composite-halves-two-keys",
    "composite-halves-two-subjects",
    "composite-label-wrong",
    "composite-prehash-wrong",
    "composite-context-nonempty",
    "composite-stripped-half",
    "composite-post-quantum",
    "composite-mldsa-context",
    "composite-hint-count-above-omega",
    "composite-hint-count-decreasing",
    "composite-hint-indices-unordered",
    "composite-hint-padding-nonzero",
    "subject-healed-frame",
    "subject-other-frame",
    "subject-other-segment",
    "subject-relabel-key",
    "cov-healed",
    "cov-broken-signed-frame",
    "sig-list-independence",
    "sig-same-key-two-values",
)
NO_RESULT = (
    "sig-grammar-not-array",
    "sig-grammar-element-not-array",
    "sig-grammar-two-fields",
    "sig-grammar-four-fields",
    "sig-grammar-algorithm-text",
    "sig-grammar-algorithm-zero",
    "sig-grammar-algorithm-unregistered",
    "sig-grammar-key-id-text",
    "sig-grammar-key-id-short",
    "sig-grammar-value-text",
    "sig-grammar-long-head",
    "sig-list-unordered",
    "sig-list-grammar-first",
    "sig-duplicate-records",
    "sig-transparent-signature",
    "proc-no-hash",
)
SEALING = (
    "xwing-kat",
    "p8-aead-kat",
    "p8-hmac-kat",
    "p8-key-schedule",
    "p8-wrap-kat",
    "p8-seal-kat",
)
RUST = (
    "honest_composite_signatures_are_valid",
    "a_key_or_value_of_the_wrong_length_is_value_length_before_any_algorithm_check",
    "algorithm_and_held_key_steps_come_before_the_lengths",
    "a_frame_with_a_malformed_envelope_but_signatures_in_grammar_has_results",
    "frames_without_a_subject_or_in_grammar_carry_no_signature_result",
    "wire_authenticity_matches_signed_and_unsigned_prefixes",
    "wire_signature_credit_uses_raw_offers_and_stops_before_verification",
    "a_sealing_input_offered_below_the_sealed_registry_is_a_typed_error",
    "composite_reports_the_classical_half_over_the_representative_before_the_post_quantum_half",
    "composite_post_quantum_half_is_ml_dsa_verify_with_the_label_context",
    "the_subject_binds_the_opener_and_the_effective_identifier_of_the_frame",
    "xwing_reproduces_the_first_vector_of_the_draft",
    "aes_256_gcm_siv_reproduces_the_rfc_8452_answers",
    "hmac_sha_256_reproduces_the_known_answer",
    "the_key_schedule_and_hkdf_reproduce_the_known_answers",
    "the_key_wrap_reproduces_the_known_answer",
    "an_entry_unwrapped_under_another_segments_info_fails",
    "the_sealed_frames_of_the_worked_example_are_sealed_again_byte_for_byte",
)


def run(argv, root):
    result = subprocess.run(
        argv, cwd=root, text=True, stdout=subprocess.PIPE, check=False
    )
    print(result.stdout, end="")
    result.check_returncode()
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "checkout", type=Path, help="checkout containing Rust and the corpus"
    )
    parser.add_argument("observer", type=Path, help="built Blood conformance.main")
    args = parser.parse_args()
    check(args.checkout, args.observer)


def check(checkout, observer):
    root = checkout.resolve()
    corpus = root / "vectors/v2"
    manifest = corpus / "SHA256SUMS"
    revision = manifest.read_bytes()
    hashes = {
        path: digest
        for digest, path in (
            line.split("  ", 1) for line in revision.decode().splitlines()
        )
    }
    entries = {}
    for part, names in (("P6", SIGNATURES + NO_RESULT), ("P8", SEALING)):
        for name in names:
            path = f"{part}/{name}.json"
            raw = (corpus / path).read_bytes()
            if hashlib.sha256(raw).hexdigest() != hashes[path]:
                raise SystemExit(f"Changed description {path}")
            cases = json.loads(raw)["cases"]
            if not cases:
                raise SystemExit(f"No cases in {path}")
            for case in cases:
                if "input_file" in case:
                    source = (corpus / part / case["input_file"]).resolve()
                    key = source.relative_to(corpus).as_posix()
                    if hashlib.sha256(source.read_bytes()).hexdigest() != hashes[key]:
                        raise SystemExit(f"Changed input {key}")
            entries[path] = len(cases)
    blood = run([observer.resolve(), corpus, *entries], root)
    for path, count in entries.items():
        if Path(path).stem in SIGNATURES:
            lists = re.search(
                rf"^{re.escape(path)} current signatures: (\d+) nonempty lists compared, 0 mismatched$",
                blood,
                re.MULTILINE,
            )
            if not lists or int(lists[1]) < count:
                raise SystemExit(f"Missing Blood signature lists for {path}")
        if path.startswith("P6/") or path == "P8/p8-wrap-kat.json":
            evidence = f"current read_result: {count} exact, 0 differing, 0 unavailable, 0 different parameters"
        else:
            evidence = f"sealing: {count} compared, 0 mismatched"
        if f"{path} {evidence}" not in blood.splitlines():
            raise SystemExit(f"Missing Blood evidence for {path}")
    rust = run(
        [
            "cargo",
            "test",
            "--manifest-path",
            "rust/Cargo.toml",
            "--locked",
            "--release",
            "-p",
            "gmeow-gts",
            "--test",
            "v2_sealing",
            "--test",
            "v2_wire_reader",
            "--",
            "--exact",
            *RUST,
        ],
        root,
    )
    passed = set(re.findall(r"^test (\w+) \.\.\. ok$", rust, re.MULTILINE))
    if passed != set(RUST):
        raise SystemExit(f"Unexpected Rust selection {passed ^ set(RUST)}")
    if manifest.read_bytes() != revision:
        raise SystemExit("Corpus changed during the checks")
    print(
        f"Both engines passed {len(entries)} shared descriptions at {hashlib.sha256(revision).hexdigest()}"
    )
    return set(entries)


if __name__ == "__main__":
    main()
