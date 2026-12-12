# P12 state and observation cases

The [state operations](state-operations.json) entry holds 64 operation judgments
derived from P12. Each case takes a fresh copy. All positions are zero-based.
These cases compare named outcomes and bytes. They do not supply compiled guests,
private keys, signed carriers or complete P7 result records.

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

The clear data slots occupy 72 and 76 bytes. The clear decision occupies 136 bytes.
One successful clear publication writes 476 mutable bytes including the six digests
and identifiers. With private protection each slot occupies 336 bytes and the same
publication writes 1200 mutable bytes. These counts exclude immutable heads and
physical write amplification. The two banks reserve twice these mutable extents.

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
For the retry case resend the identical request after publication. For a failed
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
