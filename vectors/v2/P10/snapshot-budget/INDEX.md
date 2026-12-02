<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Native snapshot budget boundaries

The [cases](cases.json) read the single SPOG row of the pinned [standalone publication](../snapshot-publication/standalone.bin). Its default binding identifies the manifest. That manifest identifies the single deciding leaf. The query assumes an independently established derivation for this binding.

Each case declares its starting evidence, resource limits, expected physical reads in order, verified identities, missing dependency, role-2 block charges and admitted decoded bytes. Omitted limits admit the complete operation. An entry in `missing` yields `incomplete/capacity`. The reader records the expected pin when it knows it. For `close` the caller supplies a publication pin, and no verified closing segment is available. A null missing dependency yields the exact row.

- `cold` verifies the two exact suffix reads under this operation's budget.
- `observed` starts with the previously verified complete close from a forward read at item boundaries.
- `cached` also holds the verified manifest and its parsed SPOG reference from that same immutable publication.

For a cold read the locator and pre-marker segment use 349 physical bytes. The closing root contributes 132 decoded bytes. Fetching the manifest uses 383 physical bytes and 300 decoded bytes. Its deciding leaf uses 90 physical bytes and 11 decoded bytes. A caller starting cold can obtain the exact row in four physical requests, two fetched role-2 blocks, 822 physical bytes and 443 decoded bytes. With the close and manifest already verified, the query needs one role-2 block and one physical request.
