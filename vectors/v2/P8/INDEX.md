# Vectors of P8

| vector | outcome | notes |
|---|---|---|
| `p8-key-schedule` | derived from the text | the key schedule of P8 section 5 for the segment key 00 to 1f: PRK = HMAC(0^32, SK), K_aead = HMAC(PRK, 82 01 01 01) and K_commit = HMAC(PRK, 82 01 02 01); a known answer of plain values with no input file; the same HKDF-SHA-256 with the test cases 1 and 3 of RFC 5869 Appendix A |
| `p8-hmac-kat` | derived from the text | a known answer of HMAC-SHA-256 (RFC 2104) with a 32-byte key, the form P8-4 requires: the key 00 to 1f over the three bytes of "abc"; plain values, no input file |
| `p8-aead-kat` | derived from the text | the 24 known answers of AES-256-GCM-SIV (RFC 8452 Appendix C.2) for the AEAD of P8 section 2, used in section 6.4 step 6: key, nonce, associated data and plaintext in hexadecimal, and the result, the ciphertext followed by the 16-byte tag; plain values, no input file |
| `p8-seal-kat` | built and matches | every value printed in 13.2 to 13.4 |
| `p8-seal-kat-keyless` | built and matches |  |
| `p8-flags` | built and matches |  |
| `p8-keys-counts` | built and matches |  |
| `p8-keys-empty` | built and matches |  |
| `p8-keys-context` | built and matches |  |
| `p8-keys-repeated` | built and matches |  |
| `p8-keys-storage` | built and matches |  |
| `p8-index-out-of-range` | built and matches |  |
| `p8-ordinal` | built and matches |  |
| `p8-length` | built and matches | a sealed frame whose payload length is outside 17 to 2^27 + 16 bytes is malformed with reason out_of_range whether or not a key is held: a payload of 16 bytes, and a payload of 2^27 + 17 zero bytes read with a capacity of 2^28 bytes for a frame; at the default capacity the second file is not checked, its stored size exceeding the capacity |
| `p8-sealed-storage` | built and matches |  |
| `p8-canonical` | built and matches |  |
| `p8-aead` | built and matches |  |
| `p8-commitment` | built and matches |  |
| `p8-two-keys` | built and matches |  |
| `p8-committing-ciphertext` | built and matches | a sealed frame whose ciphertext and tag the AEAD accepts under two keys with one nonce and one associated data (found by solving POLYVAL), read with a segment key: seal_failed with reason commitment |
| `p8-segment-lift` | built and matches |  |
| `p8-context` | built and matches |  |
| `p8-padding` | built and matches |  |
| `p8-inner-grammar` | built and matches |  |
| `p8-inner-type` | built and matches |  |
| `sealed-inner-newer-value` | derived from the text | a segment of registry version 3 read by a reader of version 2 that holds the key: a sealed frame whose inner quads frame has the order 9, a value the reader does not hold, gives unsupported_critical with the subject [2, 18] of its own envelope, is opaque with unsupported_critical and counts in unopened_sealed, and the clear terms frame after it is opaque with stopped (P8-33) |
| `p8-inner-payload` | built and matches |  |
| `p8-failed-openings` | built and matches |  |
| `p8-failed-openings-storage` | built and matches |  |
| `p8-continue` | built and matches |  |
| `p8-wrap-kat` | built and matches | X-Wing (draft-connolly-cfrg-xwing-kem-11) and the HPKE base mode of the wrap suite (P8 section 9) for one recipient entry: the recipient seed is 00 01 .. 1f and the encapsulation seed 80 81 .. bf; result records the public key, the recipient key identifier, the encapsulation, the shared secret, the info, key and base nonce of the key schedule, the wrapped key and the unwrapped segment key 00 01 .. 1f; the stored file holds a keys frame with that recipient entry and one sealed frame, and the read holds the recipient seed; the first vector of Appendix C of the draft is P8/xwing-kat |
| `p8-wrap-tamper` | built and matches |  |
| `p8-wrap-lengths` | built and matches |  |
| `p8-wrap-target` | built and matches |  |
| `p8-wrap-conflict` | built and matches | a keys frame with one recipient entry and one sealed frame that opens, read by a reader that holds the key: no key_conflict; the shapes with two entries that unwrap to different keys, and with a held key beside an entry that unwraps to another, are not stored |
| `p8-wrap-partial` | built and matches |  |
| `p8-input-duplicate` | built and matches |  |
| `p8-input-mismatch` | built and matches |  |
| `p8-sealed-pack` | built and matches |  |
| `p8-seal-scope` | built and matches |  |
| `p8-members` | derived from the text | one sealed segment under one key: a clear frame at ordinal 0, the keys frame, six sealed packs of one member each, and two member indexes, at ordinal 4 with first 0 over the packs at ordinals 2 and 3 and at ordinal 9 with first 4 over the packs at ordinals 5 to 8; both indexes are admitted by P8-62, every entry is borne out (P8-44), and no layout or claim finding is made; the six members number at most Nr, so P8-45 gives the packs one run and a conforming writer writes one index, and a reader accepts the two as written; the files with a wrong ordinal, a member left out and a first that is not a member index are not stored |
| `p8-members-grammar` | built and matches |  |
| `p8-v1-reader` | built and matches |  |
| `p8-16.5-mutations` | built and matches | 16.5, the bullet that changes byte 0 of the sealed value: seal_failed with reason aead at the sealed frame; the other bullets of 16.5 that no other entry builds are not stored |
| `frame-value-above-header` | built and matches | the vector of P1 section 10 that waited for registry version 2 |
| `p8-writer-layout` | built and matches | three sealed frames, the first and third under one key and the second under another, with one recipient entry for the second key: the first keys frame directly before the first sealed frame and the second directly before the second sealed frame; the three sealed frames open |
| `p8-layout-pass` | built and matches | two keys frames, each directly before the sealed frame under its entry, read whole: no malformed_value for any keys frame; a transparent frame between the second keys frame and its sealed frame is not stored |
| `p8-layout-two-entries` | built and matches |  |
| `p8-layout-unused-entry` | built and matches |  |
| `p8-layout-not-next` | built and matches |  |
| `p8-layout-first-use-order` | built and matches |  |
| `p8-layout-early-use` | built and matches |  |
| `p8-members-layout-misplaced` | built and matches | one sealed pack of one member, a sealed frame whose inner type is not a pack, and a sealed member index: malformed_value unordered_or_repeated at the index frame and one index_claim_failed with sealed_members at the pack; the shape with a clear quads frame between is not stored |
| `p8-members-layout-empty` | built and matches |  |
| `p8-members-layout-missing-small` | built and matches | two sealed packs of one member each, a clear quads frame, then a sealed member index covering both: malformed_value unordered_or_repeated at the index frame and index_claim_failed with sealed_members at the last pack; the shapes with the index directly after the second pack and with no index are not stored |
| `p8-clear-precedence` | built and matches | P8-19 (the key index), P8-20 (the ordinal) and P8-21/22 (the content shape and the storage) in order |
| `p8-failed-openings-order` | built and matches | failing frames spread over two segments, an honest frame at the end of each: the count runs in file order, segments in order (P8-37) |
| `p8-inner-precedence` | built and matches | P8-32 (shape), P8-31 (padding) and P8-33 (the inner content) in order |
| `p8-input-precedence` | derived from the text | P8 §4.4 tests the duplicate recipient identifier before deriving the second public key. The first entry is the X-Wing known answer. The second keeps its identifier and changes its seed. No file byte is read. |
| `p8-keys-precedence` | built and matches | the storage, the counts, the context length and the repeated key_id in the order of P8-59 |
| `p8-members-lookup` | derived from the text | one sealed segment under one key: the keys frame, two sealed packs, a member index with first 0 over them, a third pack, a member index with first 3 over it, and two sealed terms frames; both member indexes are admitted by P8-62 and every entry is borne out (P8-44), so no layout or claim finding is made for them; the second terms frame repeats the first id range, is malformed by the rules of its own type with inconsistent_counts, and is the one sealed frame not folded: it is opened, and the checks of its own type at step 10 make it opaque |
| `p8-members-first-names-neighbour` | derived from the text | one sealed pack of one member and a sealed member index whose first is the ordinal of the pack, which is the index's neighbour: the index breaks the layout of P8-62, malformed_value unordered_or_repeated at the index (position 3), opaque and counted in unopened_sealed; no claim finding. The rule that P8-62 replaced admits it, and a whole read then reports index_claim_failed with sealed_members at the index, since its first names no member index (P8-44) |
| `p8-members-first-below-boundary` | derived from the text | a sealed pack, a member index with first 0, a second pack and a second member index with first 0 whose entries list both packs: the second index breaks the layout of P8-62, malformed_value unordered_or_repeated at position 5, since its first differs from the last admitted index; the first index is admitted. The rule that P8-62 replaced admits both and gives no finding |
| `p8-members-order` | built and matches | entries with one unit_digest at the ordinals 9 and 10, and at the member indexes 2 and 10: numeric order; the reverse is unordered_or_repeated (P8-43) |
| `p8-wrap-order` | built and matches | recipient entries ascending, in the other order, and with one pair adjacent twice (P8-57) |
| `p8-wrap-pk-length` | derived from the text | a writer judgement with no input file: a recipient public key given to a writer must be bytes of exactly 1216 bytes (P8-60), so a key of 1215 bytes and a key of 1217 bytes are each an error of the wrap call and no recipient entry is written; the reader side of a wrong length is p8-wrap-lengths |
| `p8-wrap-precedence` | built and matches | one recipient entry: wrong_length, then out_of_range, then unordered_or_repeated (9.3) |
| `p8-wrap-repeat-frames` | built and matches | the same recipient and target in two keys frames: the second entry is refused by P8-49 whether or not the first was admitted |
| `p8-wrap-trial-order` | built and matches | three admitted recipient entries for one key: key_conflict when two held keys unwrap differently; one unwrap_failed when one fails (9.4) |
| `p8-members-layout-pass` | built and matches | three sealed packs of 400000 members: the first two form one run (800000 members, at most Nr) and are followed by one member index that covers both, and the third is a run of its own followed by its member index, as P8-45 places them (the input, listed in ABSENT.md): no finding |
| `p8-members-layout-cut` | built and matches | two sealed packs of 600000 members followed by one member index whose coverage holds more than Nr members of more than one pack (the input, listed in ABSENT.md): the index breaks the layout, malformed_value unordered_or_repeated at the index (position 4), and the run of the first pack, which no member index directly follows, gives index_claim_failed sealed_members at that pack (position 2) (P8-45, P8-62) |
| `p8-state-sealed-blob` | built and matches | P8 12 item 9, P3 7.2: a segment whose commit names a state with one blob entry of length 17, in sealed frames; result records three readings of the stored file: keyless, with the segment key, and with a key entry whose key conflicts; the sealing input of the second and third readings is not recorded in the case |
| `p8-sealed-pack-charge` | built and matches | a sealed pack whose directory holds two chunk members, a recipe member of charge T1 and a value member of charge T2, read by a key holder with rebuilt_bytes_per_read T1: the recipe admitted and rebuilt, the value refused, one exceeds_capacity with total_rebuilt and count T1 + T2 at the sealed frame, the rebuilds of the sealed frame in directory order; keyless: no charge, no total_rebuilt finding (P8-63) |
| `p8-audiences` | built and matches | a file of public content, two private analyses and a deliberation, each private segment sealed under a key of its own and wrapped for its readers: the read of the public, of each analysis service, of the reviewer who holds every key, and of a mirror that holds the four public keys and trusts none |
| `p8-audiences-suppress` | built and matches | the file of p8-audiences with a sealed suppress frame in the deliberation whose one entry names a public row: a keyless reader does not hide the row and counts the frame in unopened_sealed, and the reader with every key holds the row in the fold and hides it |
| `p8-private-dictionary` | derived from the text | a sealed terms frame before a clear terms frame and after one: with the key the clear frame has the expected base that its writer wrote, and without it the clear frame that follows the sealed one is inconsistent_counts, its ids are unreadable terms and its rows are dropped or held |
| `p8-rotated-audience` | built and matches | two key entries in one segment, the first wrapped for two recipients and the second for the first of them and a third: each recipient opens the frames under the keys wrapped for it, and a recipient entry for the first key that stands in the frame of the second is unordered_or_repeated and is not tried |
| `p8-recipient-conflict` | built and matches | one key entry with two recipient entries that wrap different keys: a reader with both seeds has key_conflict and opens nothing, the recipient of the sealing key opens the frame, and the recipient of the other key has seal_failed with aead |
| `p8-two-audiences` | built and matches | one segment with clear rows, sealed rows under two keys and a signed commit: unopened_sealed counts the sealed frames of every key that the reader does not hold, and the view is complete only with both keys |
| `p8-inner-count` | built and matches | the sealed pack of the worked example sealed again with member_count 2, read with the segment key: the opening passes steps 1 to 9 and step 10 gives malformed_value with inconsistent_counts; the frame is opaque with malformed, its payload state is verified, it is not folded and counts in unopened_sealed |
| `p8-inner-count-and-digest` | built and matches | the sealed pack of the worked example sealed again with member_count 2 and one byte of its inner payload_digest changed, read with the segment key: damaged_frame with payload_digest at step 9; the frame is opaque with damaged, its payload state is damaged, the count is not judged and the frame has no malformed_value |
| `p8-inner-count-and-decode` | built and matches | a pack with member_count 2 whose compressed payload begins with the generated zstd header and is cut short by one byte, sealed and read with the segment key, and the same pack as a clear frame: each has damaged_frame with decode_failed alone, is opaque with damaged and has the payload state damaged; no malformed_value is given |
| `p8-inner-external-length` | derived from the text | a sealed frame whose inner frame is an external with decoded_length 1, a payload of one byte and a wrong payload_digest, read with the segment key: the field rule of the inner type decides at step 8, malformed_value with out_of_range; the frame is opaque with malformed, step 9 is not run and the frame has no damaged_frame |
| `sealed-inner-newer-value-terms` | derived from the text | a segment of registry version 3 read by a reader of version 2 that holds the key, a sealed frame whose inner terms frame has the order 9 and a clear blob frame after it: with one byte of the inner payload_digest changed the sealed frame has damaged_frame with payload_digest at step 9 and no unsupported_critical, and the blob frame is folded; without the change it gives unsupported_critical with the subject [2, 18], is opaque with unsupported_critical and counts in unopened_sealed, and the blob frame is opaque with stopped |
| `xwing-kat` | built and matches | the first test vector of Appendix C of draft-connolly-cfrg-xwing-kem-11, the KEM of the wrap suite (P8 section 9.1): the seed and the encapsulation seed eseed as the draft prints them, and the public key pk, the ciphertext ct (the encapsulation) and the shared secret ss that it prints; recipient_key_id is the identifier of P8 section 9.2 of that public key; plain values, no input file |
| `p8-members-layout-missing` | built and matches | a sealed pack of 1048576 chunk members, Nr and so the most members one run holds (P8-45), read with its segment key: with no member index after it, index_claim_failed sealed_members at the pack (absent); with a clear terms frame and a clear quads frame between the pack and the member index that covers it, malformed_value unordered_or_repeated at the index, which is opaque malformed and counted in unopened_sealed, and index_claim_failed sealed_members at the pack (clear-between); followed by a sealed pack of one member and then one member index covering both, whose coverage holds 1048577 members of two packs: malformed_value unordered_or_repeated at the index and index_claim_failed sealed_members at the full pack, and none at the pack of one member, which the index that breaks the layout directly follows (after-next-pack); sealed packs of 1048575 and 1 members with one member index after the second covering both form one run and give neither finding (boundary-fits); every member is unreferenced_unit at its pack (P8-45, P8-62, P4-41) (the inputs, listed in ABSENT.md) |
| `p8-nesting-depth` | derived from the text | a sealed frame that opens under the held segment key, with the inner record and the decoded inner payload each a root of its own (P8 7.2, DEPTH): an item at depth 1024 is inside the bound; an item at depth 1025 in either makes the sealed frame opaque with exceeds_capacity, its payload unchecked, with the finding nesting_depth at the offset and length of the sealed frame and count 1025, and the read continues; a typed failure decided before that item stands and no depth refusal is made (P1 6.3a, shallow findings); the refusal of the inner record is the result of step 8, before every rule of step 10, and after step 9 the frame has the outcome of a clear frame of its inner type with the same content record and payload |

The table lists 87 entries. Of these, 73 were built and matched and 14 were derived from the text.

The directory [snapshot-recipient](snapshot-recipient/INDEX.md) holds the vectors of the sealed snapshot inner type (P8-65 to P8-82) with its own index and checksums; its entries are not counted above.
