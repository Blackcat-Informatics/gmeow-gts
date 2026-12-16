# Working state evidence

These are proposal inputs for [P12 §9](../../../../docs/v2/P12.md#9-evidence-for-revision-2-working-state)
and the [fixture catalogue](../../../../docs/v2/FIXTURES.md#25-working-state-evidence).
Use this checkout for both text and inputs. Verify [SHA256SUMS](SHA256SUMS)
in this directory. Keys, predictable salts, records and witness grants
are public synthetic inputs. Never reuse them in production.

Use [cases.json](cases.json) sha256:f4fb19011f87f5c3635917a9de3dd300aa920d41e46d92b5f2d4d6acc403c152 for the publications, proofs and hash comparisons.
Use [controls.json](controls.json) sha256:b7bf9e1efd39dc83abcece712dfa528ac263806d405e1245511cc87fac2d9d37 for individual mutations and results.
Resolve local files here and the base shipment names in the
[P12 suite](../../P12/INDEX.md). A digest of a file is SHA-256.
Binary fields in JSON are hexadecimal. Numbers start at zero for banks,
coordinates, elements, bytes and BLAKE3 chunks.

## Admission and limits

Take the release and definition pin from the first two fields of each
supplied request as independent inputs. Admit the exact file digest and
immutable length separately. Require a valid immutable commit. Supply
the stated grants for one operation at a time. No guest, external effect
or network fetch is needed. For a simulated remote fetch use the file
digest as a strong validator. Use registry 3, `whole`, `second_only`,
no marks or profiles, no reference encoder, P7 minimum bounded sizes and
counts and 1,000,000,000 units of each credit. Run P7 on the underlying
release or receipt, independently of a page lookup.

| Input bytes | Decoded bytes | Pages | Fields | References | Bytes hashed | Cryptographic operations | Bytes written | Recovery bytes |
|---|---|---|---|---|---|---|---|---|
| 8388608 | 8388608 | 4096 | 4096 | 1024 | 16777216 | 32768 | 8388608 | 8388608 |

Use those P12 ceilings per operation and report the revision and charges
of the meter. Allow 1 MiB of retained data. For a proof also try an input
limit equal to its encoded length and one byte less, after admitting the
decision and accounting for other inputs. The former permits verification.
The latter gives `capacity` without releasing the page.

## Publications and receipts

Use a separate copy of `initial.gts` for each request. The immutable
prefix binds `urn:proof:schema`, `urn:proof:layout`, `urn:proof:initial`
and `urn:proof:definition`. The clear epoch-zero instance identifier
repeats byte `51` 32 times. The image has 65 elements of 64 bytes each,
one per page. Initially every byte is zero. Grant the actor (byte `42`
repeated 32 times) the write to field 1, index 31, for the audience
(byte `43` repeated 32 times). Both requests write bytes `00` through
`3f` in order. Verify the supplied request digests before publication.

Each publishes generation one. The invocation bytes differ. The selected
page at 31 moves to bank one, the others remain in bank zero. The changed
page costs 72 + 64 bytes and the decision 145 + 64 bytes. Compare 345
mutable bytes written separately from physical traffic. Compare the
image and manifest pins after a full freeze with both optional fields
absent. They agree across files. The decision identifiers differ.

Use each matching receipt carrier and the original request. Supply
the [test key](../../P12/validator.bin) sha256:e28622e3f884db172ee02676b27a177d671f73ce265271c40b7528db9c414619 as held and trusted for P6
algorithm 2 with independent receipt authority for `publish`, this
instance, release, epoch and audience, valid at Unix second 1800000000.
Use the corresponding verified publication as decision evidence. Admit
the generation-one head with the given manifest pin and the matching
decision identifier as independent witnesses. Expect verified signature,
authority, request, image and decision with `current` freshness. The two
publications are alternative histories. Never grant both current authority
at the same time. A different invocation can give the same image while
failing the request check.

## Proofs and repeated updates

For each lookup independently admit the corresponding decision identifier
and generation one from full recovery. Grant access to the decision,
directory proof, adjacent identifiers and requested page for this
audience. Check the decision and one selected page only. Compare each
proof against reading the entire directory. Pages zero and 64 each
contain 64 zero bytes. Page 31 contains the new sequence.

The directory has 2089 bytes, starting with nine selection bytes.
The identifier at coordinate 31 occupies bytes 1001 through 1032,
spanning two chunks. The final chunk has 41 bytes. The three proofs
exercise a left leaf, a crossing and the short right leaf. The clear
and private shipment proofs are inline. Use their original independent
keys and grants from the P12 suite, eight encryptions spent and zero
failed opens for the private input. A single directory chunk has no
siblings. In the shipment the temperature value at index 7 and its
presence bit require different pages.

Check [boundaries.json](boundaries.json) sha256:c657527d807f7e43d121797764c1e00804cbe4c417a2a03b5ae36ad03610795c separately as directory hash
inputs only. Use an all-zero bitmap. For each coordinate j from zero
through N minus one, encode j as 32 little-endian bytes in place of
a frame identifier. Compare the compact proof and the complete hash.
At 31 and 32 pages the directory crosses from one chunk to two.
At 4088 pages the target starts at byte 65535 and needs 13 siblings.
At 4096 the final chunk has 512 bytes. Refuse 4097 pages as `capacity`
before reading any identifier. The synthetic identifiers convey no
page or publication claim.

Compare `incremental` from the initial file to the first publication.
Each changed node lists its first chunk, leaf count and chaining value,
except that the root lists the final digest. The image changes only in
chunk one. Both directory chunks zero and one change. Reconstruct both
roots using retained unchanged nodes and compare with whole-message
hashes. Drop continuity before publication and require full verification.
Repeat after interruption and on a changed permission. Never reuse
an old authorization or use a warm tree for a recovery-only retry.

## Interruptions and lifecycle controls

The two interrupted shipment files start at generation one. The next
request expects one, uses byte `52` repeated 32 times as invocation and
sets exposure 7 to 48 with the original actor and audience. Persist only
the replacement page in bank zero. Both decisions remain intact. The
generation-zero directory no longer reconstructs. The generation-one
selection still recovers 46. The private test uses salt byte `09` repeated
32 times for the data slot. Count both reservations as spent, ten in total.

The damaged private file starts at the original private generation one.
Flip the low bit of the last commitment byte of the older decision by
XOR with `01` and rebuild its P1 digest and identifier. Use the named
ledger counts and no other holders. The current decision remains intact.
For the rotation case check the freeze, then require a fresh secret in
the successor. For the exhausted case reserve the last possible failure
on decision zero. The next private open cannot start. A damaged P1 digest
instead stops that slot before private authentication.

Use the [handoff pair](../working-state-handoff/INDEX.md) for replacement
and witness failures and the [custody controls](../../examples/INDEX.md#surviving-access)
for surviving recovery paths. The control cases describe expected
judgments. They establish no filesystem, key service or implementation claim.
