# Two working files and a checkpoint

Use the [handoff procedure](../../../../docs/v2/P12.md#10-checkpoint-and-handoff)
and [pair.json](pair.json) sha256:c91919266148e7d5bc44f85660b347070c9b1ea5fa9f1b5fcb2ea97aff14b262 together. This pair exercises existing P12 operations.
It adds no reader claim. Verify the files against [SHA256SUMS](SHA256SUMS).
The keys, grants and contents are public test inputs. Never reuse them.

1. Take [source.gts](source.gts) sha256:bc00248a0a298359194f92a0dd04587745707a7dc34072101aa9f458697cc5a4 and [successor.gts](successor.gts) sha256:5281350631311f0ce2a85d7cd4d4137e3e461d9b8a6466e051b2ea086380d405 independently.
   Check the file lengths and SHA-256 values. Admit the supplied release identifiers,
   immutable lengths, predecessor pin pairs and source witness from the test harness.
   Never infer this authority from either file. Use the [limits and negative controls](../../../../docs/proposals/GIP-working-state-handoff.md#meter-and-controls). All binary values in JSON are hexadecimal.
2. Read exactly the first `immutable_length` bytes of each file as its release.
   Each prefix uses registry 2 with one segment key supplied as
   `[key_id, segment_key]`. Hold the indicated P6 public key and trust its identifier
   for these two releases. Require a valid signed commit and the complete sealed view.
   Resolve each entry of `assets` by appending its key to `urn:handoff:`.
   Require one visible binding and check the P4 name and length of its member.
   The two keys for a file serve different purposes. Only the prefix uses P8.
3. The remaining bytes form the registry 3 working segment. Supply
   `external_page_key` as the identifier and secret for this instance and epoch.
   Give each synthetic secret its own ledger, initialized with `encryptions`
   spent and zero failed opens. The slot offsets are absolute byte offsets of
   frame starts. Verify the P1 frames, open the protected payloads and compare
   the listed generation and identifier for each slot. Keep the slot inventory
   check separate from metered recovery. The four slots appear in physical order.
4. In the source, invocation number n from 1 through 14 repeats byte n 32 times.
   Use expected generation n minus one, actor byte `61` and audience byte `62`
   repeated 32 times each. Each request sets field 2, element zero, to the
   five draft bytes. Check both decision request digests. Generation 14 selects
   bank one's page written at generation 1. Freeze after the durability recheck.
5. Compare the exact image and encoded manifest with the successor's `frozen` and
   `manifest` members. Compare its `previous` definition to the source definition.
   The source's own predecessor is admitted by pin and stops the walk.
   Verify the explicit mapping, the preserved record and both initialized banks.
   The `manifest` field of each case gives the pin of a freeze of that case.
   The `assets.manifest` field gives its predecessor's manifest pin.

For a crash control, interrupt replacement before the external witness advances.
A valid candidate alone leaves the choice unresolved. Keep the old head fenced,
perform no guest invocation and withhold dependent effects. Using the source's
page credential in the new epoch fails the identifier check before opening.
A matching identifier paired with the wrong secret fails authentication. Neither
case permits plaintext recovery or resetting the old ledger.

Compare the procedure's outcomes and byte counts separately from measured
implementation costs. The witness establishes currency of the source alone.
The fixtures provide no evidence of filesystem durability or exclusive custody.

Run `pair` as the positive case and `controls/i` on separate copies of the same
pair. Apply only the named edit. For a change to inner data rebuild dependent
commitments, pins and outer encodings unless the edit targets the commitment
itself. Keep the independent grants and witness fixed unless explicitly changed.
Compare the fields in `result` and report the metered totals separately.
Instance B uses 32 bytes of hexadecimal `42`. R denotes the immutable record.
