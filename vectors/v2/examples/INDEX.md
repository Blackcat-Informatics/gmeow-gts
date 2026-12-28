# Application examples

These are supplementary inputs for the [application guide](../../../docs/v2/GUIDE-applications.md).
They add no core or profile check. Pin the specification and corpus to the Git
commit containing this index. Verify [SHA256SUMS](SHA256SUMS) from this directory.
For comparisons with the earlier review text use commit
`1262ea8d03b094885223033e51ac825d2fed6bdf`. Its reader contract lacks the new
substring and source selection operations. Test those separately against the review
text in this checkout. All keys, identifiers and records here are synthetic and
public. Keep the harness inputs out of application exports.

## Common read

Use `whole`, `second_only` and registry 3, absent marks, no reference encoder,
the minimum P7 size and count limits and 1,000,000,000 units of each work credit.
Set an application limit of 1 MiB per file. Use an empty profile list except
for the site releases. Use only the stated key inputs. Hold the [P12 test
public key](../P12/validator.bin) sha256:e28622e3f884db172ee02676b27a177d671f73ce265271c40b7528db9c414619
for algorithm 2 and trust its P6 identifier for the outer commits. This grant
does not authorize any computation or credential. Each segment key pair gives
the identifier then the key. Binary fields in JSON use hex except for the base64url coordinates in the issuer JWK. Item positions
start at the opener, member indexes at zero. A file digest is SHA-256. P4 pins
use the unit context and include the byte length. No network fetch is needed.

## Site release

[sites.json](sites.json) sha256:890c98ec9ade42775dce08aeff59d82dc89cdaeadd9ba70f2f83b53b2aa76763 supplies two independent admissions for the
[first release](sites-r1.gts) sha256:254a7d607745c9ca09eaf9ee4f9288f6723811259f504b32a1ec7187e94d6432 and [update](sites-r2.gts) sha256:ef5c19c35b04fc3b74a1f4699e0b9ed39ffff6b09392f1b2343d851c77b09bd6. Run all eleven
`files` checks. Use the file digest and release identifier as independent
checkpoint and commit inputs. Each route gives the audience, exact URL,
entry IRI, media type and P4 pin in order. Check every output against the
byte table in the guide, including both copies of the stylesheet. Neither
the inert descriptor identifier nor its assets authorize invocation.

The `refusals` entry of [sites.json](sites.json) describes the negative
[conflicting release](sites-conflict.gts) sha256:45855c8e2dba16a11b3464e181122fa66387a26063e0f16653864146dd52afc8. It is the update with the origin of `mount/b` replaced by `a`, so
`mount/a` and `mount/b` both claim origin `a`. Its core read has no findings and
passes the eleven checks. Admission refuses the release as a whole with
`conflicting mount`, naming `mount/a` and `mount/b`. The refusal is an application
result; the file profile reports nothing for it. The reference host check that refuses
it is [`project()`](../../../python/scripts/site_admission_reference.py), kept in the
application and not engine admission.

The committed bytes of this release are the source. The generator
[`gen_site_conflict.py`](../../../python/scripts/gen_site_conflict.py) makes fresh
signer keys on each run and refuses to overwrite existing outputs, so the bytes are
not reproducible from the script.

## Sealed credentials

[holder.json](holder.json) sha256:a3ad010e13d0e9b2bc4337ebc315a4d0431e4c107905270dc1b09821ebc6bd00 supplies the segment key and private comparisons for
[holder.gts](holder.gts) sha256:90850a689edfcc6a9a4fe931d0e3f13b1da945edf54f0ae432db8be1400d0e66. Item 2 is the pack and item 3 its sealed member index.
Compare lengths, SHA-256 and P4 pins inside the authorized test only. Verify the
native signatures at the supplied instant under the independent P-256 public key.

- Member zero is ASCII SD-JWT VC including a final tilde. Check the compact
  ES256 signature, the issuer, type, validity and the SHA-256 disclosure digest
  over the base64url disclosure text. No key-binding presentation is included.
- Member one is CBOR `IssuerSigned` for the synthetic mdoc type `org.example.age.1`.
  Check the untagged COSE_Sign1 issuer authentication with empty external AAD.
  Match the certificate key to the admitted key, check the mobile security
  object's validity and hash the complete tagged issuer-signed item. This
  fixture supplies a direct issuer grant and no device authentication.

For each holder and keyless view, compare the SHA-256 of the complete encoded
P7 read result and both actual charges with `observation`. Use the common read
above. Run `go test ./v2 -run TestSealedHolderExample` in the Go directory and
`uv run pytest tests/test_v2_holder_example.py tests/test_v2_validation.py` in
the Python directory. Both engines check the original member bytes. The Python
application checks the issuer signatures, disclosure and item bindings, and
reorders members in a private P4 pack. Compare the complete protected verifier
log with the two identifier lists. No presentation, production wallet
retention or device attestation follows from these comparisons.

Compare loss of the segment key with a complete read. The missing-key tuple
gives the code, position and count. For signed decision evidence also use the
[private delivery and time cases](../P12/validation-delivery.json) sha256:d6702beefbc580895a1080860fd55a8e12b23af144e398f5a9a62607a468bf60
with their own authority inputs. Their observation concerns the frozen sample
state only. Never infer native verification from that observation.

## Loss of a key

[custody.json](custody.json) sha256:afb10bc5ef4c437522c9c9ca5fdf7a633badfc3bdcff4aef1da9090235e52616 selects four views of [custody.gts](custody.gts) sha256:f6e0283b7aa77c41fd954bdc5960884494b2bf7dba9271b2c2b0b658e515d5fa.
Read the predecessor as exactly its stated prefix, ending at the first signed
commit. The original adds a second signed commit. The checkpoint is an exact
copy of the original and the restored file is a copy of the predecessor.
Compare each view with and without key A. Check both copies against the
independently supplied hashes. A segment's key indexes are zero for A and
one for B. The pack and its member index occupy items 2 and 3, then 5 and 6.

For scope S equal to the text `A` or `B`, member zero is `E(["sample", S, b])`
where b is the byte string of the ASCII word `green`.
Member one is `E(["inventory", 1, [pin, pin]])` with two references to that
record's P4 pin. Verify each against the JSON. Only the two intended members
are readable with B alone. All four views retain every outer signature and commit
check available in that view. To model a surviving backup, restore the first
key pair unchanged and confirm A opens again.

For each file compare the complete P7 digest and charges in `b_only` and
`both`. The latter includes recovery through the stated input. Run
`go test ./v2 -run 'TestCustodyExample|TestSurvivingAccess'` in Go and
`uv run pytest tests/test_v2_custody_example.py tests/test_v2_state_publication.py`
in Python. The Python handoff control opens the successor slots and compares
the candidate with the source witness after an interrupted replacement.
It tests stale key material and currency separately. It does not establish
durability, migration validity or destruction by any custodian.

### Surviving access

Use [custody-controls.json](custody-controls.json) sha256:476f52716e84f18eabcc493f62c7a210882beffdc73113199b28a8ac4da34008 for three separate signed
files. Each has the same four private members and one commit. Start with
only the listed B key. Expect the same two opaque A items as in the base
file. Restore one input as follows and verify all four members again.

- In the recipient case supply the retained P8 tuple of suite, recipient
  identifier and seed. Use the recipient entry in the first keys frame.
  Supply no direct A key.
- In the shared case pair the retained A identifier with the secret from B.
  Distinct identifiers and contexts do not separate access to a shared secret.
- In the derived case use the retained 32-byte root as the HMAC-SHA-256
  key. The message is `E(["example.custody", 1, S])` with S the scope text.
  Check B against its supplied key. Pair the output for A with its identifier.

The application creates the derived keys outside P8. These controls use
synthetic secrets only. In each case recovery rules out a claim that access
to A has ended.

## Private query evidence

[private-query.json](private-query.json) sha256:c92ddc38884cf5f7272817ad51cadd99c693d6f99b2b289c27eaeee3e5e0ba73 supplies private witness inputs and
public statement fields separately for each case. Check the pinned
[native query cases](../P10/snapshot-query-evidence/cases.json) sha256:f39d1575b15b8bd7f4116d9c7bb91a48a8f19340bb679e6cea0dcd1ef1785a8c
before using the three ASK cases of the same names. They are separate synthetic
snapshots. Replace the public example binding with the case's private binding
consistently for every scan. The string `knows` denotes the exact ASK pattern
in those cases. Each pair `[s, o]` in the join input for predicate p (L or R) denotes
a default-graph triple. Prefix s, p and o with `urn:example:` to obtain
its three IRIs. The patterns share only the subject variable. Remove only the stated right row for the withheld cases.
The application guide defines the transcript and the comparison rules.
Run `go test ./v2 -run TestPrivateQueryExample` in Go and
`uv run pytest tests/test_v2_private_query_example.py` in Python.
Compare the seven native outcomes, including both lower bounds. The Go
comparison counts matches by subject. Python composes scans and projects
bindings, checks each private opening and verifies the Ed25519 grant.
The grant omits the answer. A changed answer can still pass that signature
check. The test suite and key labels supply no proof or verification key.
Report external verification as unavailable.
