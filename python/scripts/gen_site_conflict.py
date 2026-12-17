# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""Generate the FX-112 negative release in which two mounts claim one logical origin.

The release is the second signed site release with the origin of `mount/b` replaced
by the origin of `mount/a`. The signed-candidate helper of the admission tests rebuilds
the commitments and signs the candidate with a fresh test signer. The script first
checks that the admission path refuses the candidate with `conflicting mount`, then
writes `sites-conflict.gts` and the `refusals` entry of `sites.json`. The `cases`
entries are not changed.

The output is not byte-reproducible: each run generates new signer keys. The script
refuses to run when its outputs already exist, so the committed bytes are the bytes of
the single run that created them.
"""

import importlib.util
import json
import sys
from hashlib import sha256
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
EXAMPLES = REPO / "vectors/v2/examples"
OUTPUT = EXAMPLES / "sites-conflict.gts"
INDEX = EXAMPLES / "sites.json"
ADMISSION_TESTS = REPO / "python/tests/test_v2_site_admission.py"
REFERENCE = REPO / "python/scripts/site_admission_reference.py"
CHANGE = ("mount/b", "origin", "mount/a", "origin")
REASON = "conflicting mount"
MOUNTS = ["mount/a", "mount/b"]


def load_module(name, path):
    """Load a module by path, since the scripts and test helpers are not packages."""
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    original = INDEX.read_bytes()
    document = json.loads(original)
    if (json.dumps(document, indent=2) + "\n").encode() != original:
        raise SystemExit("sites.json is not in canonical form; refusing to rewrite it")
    if "refusals" in document or OUTPUT.exists():
        raise SystemExit("sites-conflict outputs already exist; refusing to overwrite")

    reference = load_module("site_admission_reference", REFERENCE)
    admission = load_module("site_admission", ADMISSION_TESTS)
    case = reference.CASES[1]
    changed, raw, public = admission.signed_candidate(case, CHANGE)
    result = admission.read(changed, candidate=(raw, public))
    if result.findings:
        raise SystemExit(f"candidate has core findings: {result.findings}")
    try:
        reference.project(changed, result)
    except AssertionError as exc:
        message = str(exc)
    else:
        raise SystemExit("candidate was admitted; expected a refusal")
    if REASON not in message or any(m not in message for m in MOUNTS):
        raise SystemExit(f"unexpected refusal: {message}")

    entry = {
        "input_file": OUTPUT.name,
        "length": changed["length"],
        "sha256": changed["sha256"],
        "release_iri": changed["release_iri"],
        "commit": changed["commit"],
        "segment_key": changed["segment_key"],
        "inert_descriptor": case["inert_descriptor"],
        "public_key": public.hex(),
        "expect": {
            "result": "refused",
            "reason": REASON,
            "mounts": MOUNTS,
            "origin": "a",
        },
    }
    document["refusals"] = [entry]
    rewritten = (json.dumps(document, indent=2) + "\n").encode()
    if not rewritten.startswith(original[:-3]):
        raise SystemExit("existing cases would change; refusing to write")
    OUTPUT.write_bytes(raw)
    INDEX.write_bytes(rewritten)
    print(f"{OUTPUT.name} sha256:{sha256(raw).hexdigest()} length {len(raw)}")
    print(f"{INDEX.name} sha256:{sha256(rewritten).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
