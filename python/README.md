<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# gts — Graph Transport Substrate

The [GTS v2 specification](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/GTS-SPEC.md) defines the current format. The released package predates v2.

## Install

```bash
pip install gmeow-gts
```

The installed package name is `gmeow-gts`; the import name and CLI binary both
remain `gts`, and GTS files keep the `.gts` extension. Optional extras:
`pip install 'gmeow-gts[rdf]'` for `rdflib` interop and
`pip install 'gmeow-gts[db]'` for the DuckDB/Parquet relational exports.

## Verifying the build

Wheels and sdists for `gmeow-gts` are built in GitHub Actions and signed with GitHub
artifact attestations. After downloading a package from PyPI, verify it with:

```bash
gh attestation verify <path-to-wheel-or-sdist> --repo Blackcat-Informatics/gmeow-gts
```

An SPDX SBOM is also generated for each release and attached as a workflow artifact.

## Format and conformance

In the source tree, `gts.v2.decode_header(data, offset=0)` decodes one P1 header
and returns its fields, the next byte offset and the header identifier when
the hash algorithm is supported. `gts.v2.encode_header(header)` writes the
header record of a new segment, which declares registry version 3, and refuses
a header that declares any other version. Readers still read stored segments
that declare version 1 or 2.
Use `gts.v2.item_end(data, offset=0)` to walk a CBOR item at a known boundary and
`gts.v2.generation_field(data)` to identify the first item's generation prefix.
`gts.v2.decode_frame(data, offset=0)` reads a frame envelope, preserves its exact
identity fields and exposes separate checks for stored and decoded payloads.
`gts.v2.encode_plain_frame(predecessor, frame_type, content, payload)` builds an
unsigned, uncompressed envelope from a byte payload and a content record.
For frame payloads, use one `gts.v2.PayloadBudget` per read. Check frames in
reader order after checking their links. The budget guards zstd decoding and
reports the stored check independently of payload acceptance.

Use `gts.v2.read_wire` for whole-input framing, link, payload, closing, and
parity results. Use `gts.v2.read_content` for the content fold and canonical
checks. When parity repair succeeds, `repaired_copy` contains the repaired
bytes and the findings describe the original input.

For a registry version 3 segment with [P5 summaries](../docs/v2/P5.md#45-segment-summaries),
call `read_content` with immutable bytes and `registry_version=3`. The returned
`summaries` give the independent range and membership verdicts. Call
`gts.v2.sparse.select_summary(data, read, segment, position, kind, test, ...)`
with the same bytes, capacity, reader flags, sealing input and ordered key lists,
including duplicates. For an explicit work budget pass its two starting credits
as `credits`. The position is the summary's item position within the segment.

The [selection plan](../docs/v2/P7.md#39a-sparse-selection-by-attested-summary)
can exclude covered row frames only for a verified, attested negative with a
trusted signature over the whole prefix. Read every candidate. A public filter
allows guesses about terms. Never derive one from sealed data.

Both functions take `first_and_second`, which defaults to true because readers keep
reading older generations: first-generation input opens as a `first_generation`
decision for the legacy reader. With `first_and_second=False` it is refused as
`unsupported_generation`.

Use `gts.v2.preflight_extraction` to build the filesystem-free reference plan for PF-files safe host-extraction version `1`.
It accepts `ExtractionEntry` values and an `ExtractionPolicy`, returns either a complete ordered `ExtractionPlan` or typed
refusals, and never touches a destination. Platform adapters implement the section 7 handle-relative construction rules;
`check_resolution_step` and `check_publication` expose the identity and atomic-publication decisions for adapter tests.

Use `gts.v2.evaluate_secure_acceptance` to apply the strict P7 application
decision to exact candidate bytes. The function accepts no decoded result or
reader callback: it runs the Python whole-input reader on the candidate and
evaluates the result from that same call. Configure its `ContentCapacity` and
`SignatureVerifier` when the defaults do not describe the intended read.
The Python engine has no forward reader, so this helper does not expose the
specification's forward-acceptance form; it never accepts a caller-supplied
forward observation as a substitute.
Supply a `SecureAcceptancePolicy` and a checkpoint obtained from an external
authority; never derive the expected checkpoint from the candidate being
judged. `encode_secure_acceptance` produces the normative result record.

Use the [v2 reader requirements](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/v2/P7.md) and the [v2 conformance corpus](https://github.com/Blackcat-Informatics/gmeow-gts/tree/main/vectors/v2) when implementing the current format.

## Inspect or invoke a P12 operation

Call `gts.v2.executable.inspect_operation` with immutable release bytes, an
independently admitted commit identifier, an operation IRI, a byte ceiling
and a whole-read capacity. It checks the P3 bindings and returns the descriptor,
verified assets and missing pins. Inspection and P7 reads run without a VM.
The inspector accepts a single directly linked segment of terms, bindings,
inline blobs, executable frames and commits. Invocation supports epoch zero.

To exercise the reference guests run `uv sync --locked --extra operations`
in this directory. Call `invoke` with an independent `Invocation`, a policy
callback and a publication adapter. The policy authenticates the actor and
checks the release, definition, operation, audience and generation. It returns
an `Authority` or denies the request with `None`. The adapter takes canonical
request bytes and a dispatch function. Under its writer lock, check retries
and generation, dispatch at most once on the selected logical image, recheck
authority and publish the returned bytes under [P12](../docs/v2/P12.md).
Propagate guest refusals without writing. Return the decision status and
generation. Recover uncertain decisions without dispatch. Only a fresh
commit releases outputs and intents. External delivery requires separate
authorization and deduplication.

The `straight-line-1` feature set accepts one integer Wasm function with
bounded memory or one Lua function with local bindings, binary transfers
and integer expressions. Use `wasmtime-51.0.0` or `lupa-2.9` and meter
`python-1`. The program ceiling is 65,536 bytes. Reserve four work units
per program byte plus one and 128 compilation bytes per program byte plus
65,536 before runtime setup. Charge input, observations, the image copy,
stack reserve, program buffers and guest memory before execution. Count
straight-line Wasm instructions with a separate engine fuel guard or use
a private Lua instruction hook. Limit transfers, outputs and distinct dirty
bytes under the smaller descriptor and policy limits.

These paths exercise bounded reference programs. The logical compilation
charges do not bound native compiler allocation or provide process isolation.
Use only trusted fixtures. The engine makes no full runtime conformance or
deterministic replay claim.

## Verify a certification or append a renewal

Use the following command with an independently supplied archive identity, purpose, certificates,
issuers, timestamp policy and infrastructure algorithm OIDs. Each role option takes the DER leaf,
DER issuer and both endpoints of an inclusive grant. Use two positive sequence numbers or two
ISO timestamps with time zones. Repeat the role option with the replacement key and its grant
to authorize rotation. A source of `-` reads from standard input. This example uses a separate
shell argument for each permitted infrastructure algorithm in the deployment's policy.

```bash
python -m gts.v2 verify-certification archive.gts --policy archival \
  --archive "$ARCHIVE_ID" --purpose "archived publication" \
  --ml-signer ml.der issuer.der 1 25 --hash-signer slh.der issuer.der 1 25 \
  --tsa tsa.der tsa-issuer.der 1 25 --timestamp-policy "$TSA_POLICY" \
  "${INFRASTRUCTURE_ALGORITHM_ARGS[@]}"
```

Exit status zero requires a verified carrier at the end of the candidate. The JSON result gives
the verified head, checkpoint relation, role certificate fingerprints, infrastructure algorithm
OIDs, and digest and signature results. Build the shell array from repeated
`--infrastructure-algorithm OID` pairs taken from your trust policy. Supply an independently
retained head object with `--checkpoint head.json` to accept that exact head or its verified
archival successor. The `aligned` policy uses only the ML-DSA-87 signing role and requires a
fresh independent issuer CRL via `--crl issuer.crl.der`. Set the maximum acceptable CRL age
with `--max-crl-age-seconds` (default 86,400). The verifier requires an OpenSSL executable with the selected algorithms
and a writable scratch directory.

Use `gts.v2.append_certification` with an immutable file extent, a `CertificationTrust`, an
`OpenSSLVerification` provider and one `CertificationSigner` per role. Each signing callback
receives the exact statement bytes and returns detached DER CMS. The archival timestamp callback
receives the completed evidence preimage and returns an RFC 3161 token. The function returns the
verified carrier bytes. Serialize appends or compare the source extent and trusted head before
publishing them. [Certification requirements](../docs/v2/P11.md)

## Verify a frozen observation

Use `gts.v2.validation.verify_observations` for an epoch-zero release and
one observation segment. Supply the original carrier, independent release and
manifest pins, expected field ranges, policy, purpose, audience, evidence pins,
P6 keys, role grants, evaluation time and limits. The release provides the assets
through direct P4 blobs and P3 bindings. The observation segment contains any
additional blobs, the manifest, optional statements and a covering commit.
A changed working image does not invalidate an earlier signature. Supply a
trusted current head and require current status for a freshness decision.

Check each returned judgment separately. A signed failure retains its signature.
Missing keys, missing grants and a different audience have distinct results.
Supply the exact P11 suffix and offline policy 2 verification inputs through
`TimeEvidence` for an independent existence bound. A signer date alone gives
no such bound. Preserve the original bytes through export and repacking,
including the opener, release, signatures, covering commit and any P11 suffix.
For private delivery supply a `Delivery` with the externally authorized
audience, recipient key and pin of the original member. The verifier accepts
one recipient-sealed pack, its sealed member index and a covering commit.
The member must include any supplied certification suffix. A missing key
or an audience outside the grant yields an opaque judgment without statement
details. Opening the pack and verifying its member share the remaining P7
work credits, cumulative decoded bytes and item count. The inner statement
still requires its own P6 signature.

Pass a fresh `Usage` for the direct verification meter, revision 1. It counts
input before the whole read, binding and grant references, decoded blob bytes,
manifest hashing, page and field visits, element validation and statement
checks. P7 read credits and P11 certification limits apply separately. The
operation performs no writes or recovery. A refusal returns no judgments.
Migrated definitions, execution evidence, transitions and projections
are outside this verifier's admitted view. See [P12](../docs/v2/P12.md).

## Working files

See [Working files in Python](STATE.md) for publication, recovery, freezing,
private key accounting and measured update costs.

## Convert to v2

With the Python engine built from this source tree, convert a legacy file and
write its detached proof to a separate path.

```bash
python -m gts.v2 convert source.gts -o converted.gts --proof converted.proof.cbor
```

Use new output paths. In Python, pass `Path("source.gts").read_bytes` to
`gts.v2.convert`. A successful conversion returns `Converted` with the file
bytes and an encodable proof. A refusal returns `ConversionStop` with its
reason and byte offset. [Conversion requirements](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/v2/P9.md)

## License

See the repository’s [licensing terms](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/LICENSING.md) for the package and its documentation.
