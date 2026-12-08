# Vectors of PF-rollset

| vector | outcome | notes |
|---|---|---|
| `rollset-pass` | built and matches | a catalogue of three members that passes checks 1 to 6: member 1 binds content, member 2 binds head and member 3 binds bytes; a reader that implements the profile at six checks reports no finding, and a reader that does not reports the one profile_not_checked of PF-rollset 1 |
| `rollset-check-1-order-datatype` | built and matches | the passing catalogue with one change: the catalogue states no orderDatatype; exactly the finding of check 1 with count 1 (PF-rollset 3) |
| `rollset-check-2-file-digest` | built and matches | the passing catalogue with one change: member 3 states no fileDigest; exactly the finding of check 2 with count 1 (PF-rollset 3) |
| `rollset-check-3-ordinal-gap` | built and matches | the passing catalogue with one change: member 3 states the ordinal 4, so the ordinals are 1, 2 and 4; exactly the finding of check 3 with count 1 (PF-rollset 3) |
| `rollset-check-4-predecessor` | built and matches | the passing catalogue with one change: the predecessor of member 3 is member 1; exactly the finding of check 4 with count 1 (PF-rollset 3) |
| `rollset-check-5-content-digest` | built and matches | the passing catalogue with one change: member 1 binds content and states no contentDigest; exactly the finding of check 5 with count 1 (PF-rollset 3) |
| `rollset-check-6-order-type` | built and matches | the passing catalogue with one change: orderMin of member 2 is an integer, not a time; exactly the finding of check 6 with count 1 (PF-rollset 3) |
| `rollset-hidden-statement` | built and matches | the passing catalogue with a second head for member 2: when a suppress frame hides that statement the checks do not judge it and there is no finding, and without the frame the member fails check 2 (PF-rollset 3, the visible dataset) |
| `rollset-holder` | built and matches | the member files of the catalogue of rollset-pass and the outcome of the holder procedure of PF-rollset 4 for each entry (a holder outcome, not a finding of a reader): the bound identity is the content digest for entry 1, the head for entry 2 and the digest of the whole bytes for entry 3, each computed with blake3_256 of the header of the catalogue |

Totals: built and matches: 9; derived from the text: 0 (9 entries).
