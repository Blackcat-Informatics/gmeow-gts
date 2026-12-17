# P12 state and observation cases

The [state operations](state-operations.json) entry holds 64 operation judgments
derived from P12. Each case takes a fresh copy. All positions are zero-based.
The [publication cases](publication.json) add 45 judgments and use the byte
fixtures below. The [executable releases](executables.json) include Wasm and
Lua programs for explicit invocation. Keep inspection inert. The operation
judgments alone do not establish runtime or storage interoperability.

## State

For `crate` use epoch 1, generation zero and clear protection. Bind an epoch-zero
predecessor and migration with the same initial image. Use two logical pages
of 64 and 68 bytes. The immutable release includes the definition and its dependencies,
a valid commit and a checked closing index. Preserve the original file to compare
the immutable release and the terminal commit after each success. Apply generous
limits unless the case specifies a refusal. When a request differs, allocate a new
nonzero invocation ID unless the case explicitly reuses one.

The 132-byte initial image is all zero except byte 30, which is hexadecimal `2c`.
It has 32 four-byte records followed by a four-byte presence map. All fields
have stride 32 bits. Field 1 is a signed 16-bit temperature in tenths of a degree
Celsius at bit zero, with presence starting at bit 1024. Field 2 is an always-present
unsigned 16-bit exposure in minutes at bit 16. Use full representable bounds.
The default update sets exposure at index 7 to 46. The `updated-crate` image has
byte 30 equal to hexadecimal `2e` and every other byte zero. For `two-page` also set
exposure at index 16 to 17 in that transaction. For `private-crate` use the same
logical inputs with fresh independent epoch protection, and perform the default update.
Apply a private fault to this committed file unless it interrupts that update.
Recompute the public digest and identifier for an authenticated padding fault.
For reader cases change only the named field and regenerate dependent P1 fields,
links and roots. Read with registry version 3 unless specified. Use the last
segment for a sparse unit lookup at the working file end.

Use revision 2. The clear data slots occupy 72 and 76 bytes. The decision
holds 137 bytes, including one selection byte. Replacing page zero and the
decision writes 337 mutable bytes including two digests and two identifiers.
For private storage both slots occupy 336 bytes each and the same edit
writes 800 mutable bytes. The two banks reserve 954 clear or 2400 private
mutable bytes. These counts exclude immutable fields and physical amplification.

For `status` use one 256-byte page with 1024 always-present two-bit enum elements,
ID 1, offset zero, stride two and admitted codes 0, 1 and 3. Set byte 64 to
hexadecimal `f3` and every other byte to zero. The requested change replaces only
bits 2 and 3 at byte 64. The invalid-code case leaves the byte at `f3`.

### Image and commit checks

Use algorithm 1. Compare these P4 unit digests before and after the update.

| Image | Digest |
|---|---|
| Crate, 44 minutes | `d81d6dd27f528e5529bd31351f843c29cb2887733b14559e859d147d461f2b18` |
| Crate, 46 minutes | `d3c7d298ba4d3d9b06b9ceca9a8d15573fc9862aa3ce01225bda97eb2c9ac49a` |
| Status, original | `75f87b347d74e12e233e07faf10e560e11586a6ecbbc5bf78a257ccd25f4b8e9` |
| Status, updated | `1d5cda4ad4a626c726bb900134afbdf101587965eb0de9964dd2b107a1bf6971` |

The dedicated segment starts with `8701020301810181018101`. Both protection
choices and all generations have the same ordinary identifiers and range root.

| Field | Digest |
|---|---|
| Opener | `5c2216fae2b497ee150b791298d8f05a44da828ce01bbef50ef0de41e730068d` |
| Commit root | `8d37357c084dc716a504878c48f8115e9ac8345479d814875405b2b5e0b4948e` |
| Commit identifier | `b87027cca1ffa5d87fccd5e0b5cb03a277a852b204fa530f94ab8092f4055414` |

The last ten bytes of the commit identifier and the empty signature list
fail P1 locator recognition at step 2.

## Byte fixtures

[Clear initial](clear-0.gts) and [clear updated](clear-1.gts) hold the same
immutable release and unchanged terminal commit. [Private initial](private-0.gts)
and [private updated](private-1.gts) use another release with the same logical
values. These examples use epoch zero, a plain committed prefix with no closing
index and public synthetic data. Each release binds `urn:x:a` through `urn:x:e`
to the schema, layout, initial image, policy and definition in that order.
Use the clear or private request bytes from `publication.json`. The generation
zero decisions both select `00`. Decision one in the updated file selects
`01`. Only its slot and bank one's first data slot change.

Use 32 repetitions of hexadecimal `11` for the clear instance, `12` for
the private instance, `20` for the key identifier and `30` for the secret.
The six initial private salts repeat the respective byte `01` through `06`
32 times in physical order. Use repeated `07` and `08` for the new page
and decision. These predictable values are exclusively for reproducing
the corpus. Production keys and salts require fresh cryptographic entropy.

[Signed validation](validation.gts) appends the generation-zero manifest,
a revision 2 statement and its covering commit to the clear immutable prefix.
The original image precedes the manifest in that prefix. The manifest digest
is `5c4dc3ad272fddddb2a1ee5b7efc62784ad5e3154478b5398af113061f14933a`.
The statement digest is `aea435dde579fccff3d3bab7eb299213f1b587941e0c8ca0d6b4ca6574da687d`.
Use [the composite public key](validator.bin) as held and trusted. The public
test seed is 32 repetitions of `53` followed by 32 of `54` in hexadecimal,
with deterministic P6 signing. Admit role `validator`, purpose `accept cargo`,
the audience of 32 bytes `43`, policy `urn:x:d` version `1` and exposure 7
of this instance and epoch. The policy permits at most 45 minutes. Use
the updated generation's manifest for the current head. The claimed time
is the Unix epoch. No independent time evidence accompanies this carrier.
For a substitution vary only the named verification input. Host grants
remain independent of the carrier.

### Independent time and private delivery

[Validation delivery cases](validation-delivery.json) give independent trust
inputs for the signed observation above. For the timestamp case append
the complete policy 2 suffix to the original signed carrier. Trust only the
listed leaf certificates under the listed issuer for sequence one. Apply a
maximum CRL age of 86,400 seconds. Use the listed evaluation instant for
the validator grant and P11 verification. Report the RFC 3161 existence
bound separately from the claimed instant. Use the later head for freshness.

For private delivery the original signed carrier without a certification is
the single blob member of a P8 pack. Hold the listed public test recipient
seed for the intended audience only. Compare the complete member pin before
the separate inner verification. Repeat with no recipient key and with an
unrelated audience. Each refusal discloses no statement or signer. Keep the
original member bytes intact when exporting or repacking evidence.

## Operations

[Executable releases](executables.json) supply the committed Wasm and Lua
carriers for the crate update, plus missing-code and unsupported-runtime
variants. Use the listed release identifier and operation IRI as independent
inputs. Compare the frame identifier, runtime, pins and code availability
without dispatch. Registry version 2 reports an unknown noncritical type
and continues the fold. Use epoch zero and the clear crate image for explicit
invocation. The actor, audience and invocation identifier each contain 32
repetitions of hexadecimal `61`, `62` and `69`, respectively. The two-byte
input is `0200`. No observations or external effects are granted.

For `operation` bind a release descriptor to a program that reads exposure at
index 7, adds two minutes, stages the result and returns the new two-byte
unsigned value. Supply one two-byte unsigned increment and require one two-byte
unsigned output, both in minutes. Admit only that slot, the input, read, write
and output functions and the selected audience. Use both runtime contracts on
independent copies. A refusal after dispatch publishes no image change or effect.
For recovery use the original request in recovery-only mode. Every retry
requires a successful durability barrier and a verified matching decision. For a failed
decision flush write the full decision and fail only the durability acknowledgement.
Use the status layout instead for the adjacent-entry case and a full-width unsigned
parameter for the width case. The observable initialization test is inspection only.

## Evidence

For `observation` take the frozen generation-zero crate image with the scope
restricted to field 2 at index 7. Select one policy and version, a directly
signed passing statement and a trusted matching role. Bind the independent
head to the generation-one manifest of the updated crate. Hold all dependencies
unless the case removes one. Verify the exact original carrier, including after
private packaging. A substitution is tested against the original admitted pin
or requested scope. Compare the affected dimension independently of the others.
The two-statement case uses distinct authorized signers and the same claimed time.

## Working evidence

Use [working evidence](working-evidence.json) for the separate decisions of
[P12 §9](../../../docs/v2/P12.md#9-evidence-for-revision-2-working-state).
Apply each change independently to the successful default update in the
clear file. Assume full recovery under a continuous lock, a storage fence,
an immutable view with one strong validator, valid grants, sufficient limits
and a witnessed current head. Compare only the named judgments.

For a page, use coordinate zero and a compact proof from the recovered
decision. Its directory has one selection byte and two identifiers.
Count logical page bytes disclosed to the caller. Change the validator
between the decision and page reads in the continuity test.
For reuse, test eligibility to skip unchanged page checks. For receipts,
start with a verified signature and grant, matching request, image and
current manifest. Vary the independent decision witness at the same
coordinates or the supplied request. For handoff, simulate restart after
installation with an outstanding reservation and no authority to finish.
Keep both files fenced. These decisions alone establish neither the
cryptographic validity of a receipt nor a storage guarantee.

## Proofs, receipts and handoff

Run the [page proof, reuse and receipt cases](working-state-evidence/INDEX.md)
and the [checkpoint and handoff pair](working-state-handoff/INDEX.md) with the
specified independent inputs. Preserve the historical immutable prefixes exactly.
