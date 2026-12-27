<!--
SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
-->

# GTS — Blood engine

An engine for the
[GTS v2 specification](https://github.com/Blackcat-Informatics/gmeow-gts/blob/main/docs/GTS-SPEC.md)
in the Blood language, written from the text of the specification. It is Blood code only: it has no
C interface, no native library and no foreign function.

The engine reads the wire layer. It has no writer and no `gts` command, and it is not one of the
full engines. The package name `gts` and the folder name `blood` are provisional.

## Use

The package needs compiler 0.0.23 and asks for no host access. The caller reads the file.

```bash
blood pkg add github:Blackcat-Informatics/gmeow-gts@TAG --path blood
```

No release tag for this package exists. Until one does, give a full commit hash in place of `TAG`.

```blood
namespace app

pub fn main() needs { std.sys.Env, std.sys.Fs, std.sys.Stdio } fails { std.sys.IoError } {
    let args = std.os.args()
    if args.len() != 1 {
        std.sys.Stdio.eprintln("usage: app FILE")
        return
    }
    let bytes = std.sys.Fs.read(args[0])?
    let report = gts.read_sound(bytes, gts.ReadOptions {}) catch {
        gts.Refused { finding } => {
            std.sys.Stdio.write_out("refused with finding code ${finding.code.code()}\n")?
            return
        }
    }
    std.sys.Stdio.write_out("${report.segments.len()} segments\n")?
}
```

- `gts.read` reads the whole input and always returns a `Report`: the segments, their frames and
  every finding in the order of the specification. A damaged file is a normal result.
- `gts.read_sound` fails with `Refused` at the first finding that is not information. The finding
  keeps its registry code, its reason and its place in the file.
- `gts.ReadOptions` carries the capacity of the reader and the point at which the source failed.
- `gts.cbor`, `gts.hash` and `gts.blake3` are the layers below.

## Coverage

| Part | Implemented |
|---|---|
| P1 | The CBOR encoding, headers, resync items, frames, identifiers, links, payload integrity, capacity, healing at a scan pattern, the resync parity test, and the wire findings |
| P2 | The registry of version 3, and the values of versions 1 and 2 for reading |

The following are absent. A report makes no claim about them.

- Writing.
- The content of a frame, the closed payload grammars and the fold.
- The nesting bound inside a decoded payload. The bound applies to every wire item, but a payload
  that nests too deeply is reported as verified.
- Commits, indexes, and repair from parity units.
- Signatures and sealed frames.
- Access other than a read of the whole input, and marks that the reader honours.
- The first format generation. Such a file gives the finding `unsupported_generation`, and nothing in
  it is decoded.

## Design

The core package declares `caps: []`, so the compiler proves that it cannot reach files, the
network, the clock or the environment. The conformance runner is a separate workspace member with
the access it needs.

| Blood feature | Use |
|---|---|
| Typed errors | `Refused`, `cbor.Violation` and `cbor.EncodeError` are values in the signature |
| Closed enums | Findings, reasons, openers and outcomes; a match that misses one does not compile |
| Capabilities | None for the core, three for the runner |
| Ownership | The input is borrowed and never copied; hash states and reports move |

Some features are left out because the engine has no use for them:

- Linear types: the engine holds no resource that must be closed.
- Services in the core: it has no host access to inject.
- Concurrency: each frame identifier depends on the one before it.
- Foreign functions: the engine is Blood code only.

BLAKE3 is the package's own code, because it defines the bytes of a stored identifier and must not
change with the compiler. The tests compare it with the published BLAKE3 vectors and with
`std.hash`. Zstandard decoding uses `std.compress.zstd` with a bounded output, after the engine has
compared the frame header itself.

Neither implementation has had a security audit.

## Checks

```bash
cd blood
blood check
blood test
blood lint
blood build conformance.main -o ../.stage/conformance
../.stage/conformance ../vectors/v2 P1 P2
```

`blood test` and `blood build` need Clang 16 or later. The runner compares each field that the engine computes with
the stored result, prints every difference, and counts the cases it does not run with the reason.
Its status is 0 when every case for a current reader matches, 1 when one differs, and 2 when the
corpus cannot be read. Status 1 is the present result: P1 has six differences and P2 has two.

- Three P1 cases need the nesting bound inside a payload, which is absent.
- `header-previous-head-unheld-algorithm` and `resync-previous-head-unheld-algorithm` in P1, and
  `registry__unknown__item_kind` and `registry__unknown__storage_kind` in P2, store another reason
  than P1 sections 2.2 and 2.7 give.
- `marks-registry-version-not-raised` in P1 treats a finding code of registry 3 as unknown.

Cases stored for readers of registry versions 1 and 2 are counted apart, because the engine reads as
a reader of version 3.

## License

MIT, Apache-2.0 or Mulan PSL v2, at your option. See `LICENSE-MIT`, `LICENSE-APACHE` and
`LICENSE-MULAN`.
