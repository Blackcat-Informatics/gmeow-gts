<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# First-generation COSE protected headers

**Decision status** — `proposed` for the first-generation reader used by
[P9](../v2/P9.md) at generation 2 publication.

## Contract and compatibility

[First-generation §9.2](../../archive/v1/docs/GTS-SPEC.md#92-signatures-optional-algorithm-agile)
defines the protected map grammar, parameter types and reporting order.
A verifier must decide whether a header is malformed before resolving a key.
A generic decoder can collapse duplicate keys or admit values that another
decoder rejects. Scan the original bytes under the integer and nesting bounds.
Retain the protected byte string unchanged in the signature preimage.

Use private COSE labels below −65536 for arbitrary grammar probes. Reusing
registered labels makes the expected answer depend on whether the decoder
checks the registered type. Do not reinterpret signed bytes or transfer the
signature to a different map. A first-generation signature with a malformed
parameter fails validation. This decision changes no P6 algorithm, profile,
package interface or registry assignment.

## Verification

Regenerate the [signed cases](../../python/scripts/gen_signed_vectors.py)
with the fixture keys. Compare the status and reported key identifier with and
without the verification key in each first-generation reader. Cover repeated
keys, ordering, shortest encodings, trailing bytes, UTF-8, integer limits,
nested containers and the types of registered parameters. Verify that private
nested values are independent of header parameter labels. Check that an
unsupported algorithm grants no authority and that a malformed parameter
does not cause key lookup. For the delegated P9 cases compare each engine's
own result with the enclosed bytes using the [comparison procedure](../GTS-CONFORMANCE.md).
