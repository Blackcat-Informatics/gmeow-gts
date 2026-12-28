<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# P11 certification vectors

[admission](admission.json) separates P7 structural findings from explicit
verification. A named negative case uses the edits of `negative.json`.

[manifest.json](manifest.json) describes four complete generation 2 files. The aligned file
contains one ML-DSA-87 certification and an empty on-wire CRL list. Supply the DER CRL named
by `aligned_crls` from the caller. The three archival files exercise genesis, renewal after an
ordinary segment, and rotation of both signing keys. Each carrier includes an issuer-signed CRL.
The third CRL records the former ML-DSA signer's revocation after the second token's generation
time. Its earlier certification remains valid at that time.

Each `head` records the carrier offset, encoded length, SHA-512 and SHA3-512. Its
`source_extent` stops at the first byte of that carrier. Load the role certificates, key
fingerprints, inclusive `grant_sequences`, allowed `infrastructure_algorithms` and
`max_crl_age_seconds` from the manifest as independent caller inputs. The RSA PKI, SHA-512
issuer signatures and RSA/SHA-256 timestamp signatures exercise reporting of the infrastructure
behind the two archival signature families. Compare the reported OIDs for each usage with
`infrastructure_usage`. All DER certificates and CRLs in this directory are public test fixtures.

[negative.json](negative.json) gives shared verification and checkpoint cases. For each case:

1. Load the positive file named by `source`. If the case supplies `replace_carrier`, keep the
   prefix of length `source_extent` and append the named replacement carrier. Apply each
   `patches` pair in order by overwriting bytes at its zero-based offset with the decoded hex.
   Apply `truncate` last. Confirm the resulting file's SHA-256 against `sha256`.
2. Use the case's `mode` and UTC `verification_time` when supplied, or the suite defaults.
   `timestamp_unix` is the corresponding Unix time for readers using whole seconds. Start
   with the independent trust inputs for that mode. Remove the named `omit_grant` or
   `omit_infrastructure_oid`, add `extra_ml_grant`, or replace the TSA with `tsa_grant`
   as directed. `grant_bounds` replaces the inclusive sequence interval for its named
   certificate. `aligned_crls`, `max_crl_age_seconds` and `limits` override the caller's inputs.
3. Compare the result with `expect.status` and the retained head with `expect.head`. A null
   head means no verified head is available. Incompatible role grants give `invalid` before
   any file read. A named `checkpoint` supplies that positive case's sequence, offset,
   encoded length and both carrier digests independently. Compare the reported relationship
   with `expect.checkpoint_relation`, which defaults to `not_supplied`.
4. Where `expect.certification_hex` is present, compare all eleven fields of the encoded
   [certification result](../../../docs/v2/P11.md#4-reading-and-resource-bounds) byte for byte.
   The evidence offset and lists describe the last matching carrier admitted to verification.
   The head, extents, time, authorities and infrastructure describe only the retained head.
   Preserve the original signed prefix even when an opener has a foreign declaration.

The `uncertified-suffix` cut ends after a complete ordinary segment. The checkpoint matches
the earlier head exactly, but acceptance fails. The `torn-successor` cut is inside the next
commit. The `withdrawn-checkpoint` case supplies the previous head and requires `unseen`
after its withdrawal. In `zero-scan-budget`, refusal precedes the first read. The checkpoint
is `unseen` with status `refused` and no evidence offset.

The revoked-signer, revoked-TSA, expired-certificate and retrospective-invalidity cases carry
signed evidence and complete outer commits. The two altered archival signatures and the swapped
signature roles have valid timestamps over the supplied CMS bytes. A missing fresh status
preserves the previously verified head for its own extent. The rotated-key renewal that proves
invalidity at the previous signing time withdraws that head.
