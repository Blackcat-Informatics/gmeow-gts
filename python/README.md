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
registry version 1 header record for a segment writer.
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

## Verify a certification or append a renewal

Use the following command with an independently supplied archive identity, purpose, certificates,
issuers and timestamp policy. Supply each certificate in DER format. Repeat a role option to
authorize a replacement key. A source of `-` reads from standard input.

```bash
python -m gts.v2 verify-certification archive.gts --policy archival \
  --archive "$ARCHIVE_ID" --purpose "archived publication" \
  --ml-signer ml.der issuer.der --hash-signer slh.der issuer.der \
  --tsa tsa.der tsa-issuer.der --timestamp-policy "$TSA_POLICY"
```

Exit status zero requires a verified carrier at the end of the candidate. The JSON result gives
the verified head and each required hash and signature result. Supply an independently retained
head object with `--checkpoint head.json` to detect rollback. The `aligned` policy uses only the
ML-DSA-87 signing role. The verifier requires an OpenSSL executable with the selected algorithms
and a writable scratch directory.

Use `gts.v2.append_certification` with an immutable file extent, a `CertificationTrust`, an
`OpenSSLVerification` provider and one `CertificationSigner` per role. Each signing callback
receives the exact statement bytes and returns detached DER CMS. The archival timestamp callback
receives the completed evidence preimage and returns an RFC 3161 token. The function returns the
verified carrier bytes. Serialize appends or compare the source extent and trusted head before
publishing them. [Certification requirements](../docs/v2/P11.md)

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
