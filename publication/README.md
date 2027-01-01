<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# Publish the GTS v2 standard

The publication at https://gtsformat.org/standard/ binds one version of the
standard, its implementer guide, profiles, companion and conformance evidence.
The signed inventory covers the source objects, navigation graphs, identifier
index, independent observations and Blood reader. A discrepancy records an
unresolved corpus job. A witness identifies the lines exercised by a test.
Neither establishes general conformance.

Use Bash, Git, GNU coreutils, Zstandard, Python, Node 24 or later and GnuPG.
Use the Linux x86-64 publisher built from isotrip commit
625be9752272393bd9cbc6e868c7325e24b11ea9. The [tool inventory](tool.sha256)
identifies its executable, WebAssembly module and notices.

Set `WEB` to the [Isotrip web reader](https://github.com/Blackcat-Informatics/isotrip/tree/main/blood/web)
directory at Git tree `28e2a60d592beb47bc436ab4b4313deb845a2e2e`.
The [reader inventory](reader.sha256) pins the entry template, styles and
modules independently of the native publisher. The build combines the
[reader settings](reader.json) with the data, index and observation roots.
It binds the catalog digest and canonical URL to the entry page before
signing. The site supplies the adjacent theme directory. Keep presentation
out of the publication settings and include the same theme when packing
the research archive.

Supply the expanded corpus as
described in the [vector instructions](../vectors/v2/README.md) and the input
directory from the [interoperability study](https://github.com/Blackcat-Informatics/isotrip/tree/625be9752272393bd9cbc6e868c7325e24b11ea9/examples/format-spec).
Run from the repository root with fresh output paths.

```sh
bash publication/sources.sh . .stage/standard-input .stage/expanded "$STUDY"
bash publication/build.sh "$PUBLISHER" .stage/standard-input .stage/distribution "$WEB"
cd .stage/distribution
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --quiet --check SHA256SUMS
node verify.mjs . --full
```

The build requires the publication signing subkey. Verify its fingerprint
against the public key at https://gtsformat.org/pgp/github-signing.asc.
Transfer the distribution and the separately reviewed inventory digest to the
site build. Preserve the prior distribution until the replacement qualifies.

The [recipe](standard.tsv) pins a source revision, input inventory and
coverage totals. Review changed inputs, study hashes and totals together.
Keep the identifier stable. Increase the publication revision when the
contents change. The [observations](observations.tsv) bind to the resulting
directory digest at build time. Review each target, attribution and evidence
digest before signing. Local reading notes stay outside this collection.
