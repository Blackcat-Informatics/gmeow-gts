---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Capability
id: cap:gts-command-line
title: "The gts command line"
description: "Selects a gts command by name, answers help and unknown commands in the language of the caller, and reports and repairs version 2 files with the info and repair commands."
state: delivered
bindings:
  code:
    - gmeow_gts::bin_crate::gts::main
    - gmeow_gts::bin_crate::gts::i18n
    - gmeow_gts::bin_crate::gts::cmd_info
    - gmeow_gts::bin_crate::gts::cmd_repair
    - gmeow_gts::bin_crate::gts::parse_info_capacity
    - gmeow_gts::bin_crate::gts::info_v2
  tests:
    - gmeow_gts::test_crate::cli::localized_help_and_unknown_command
    - gmeow_gts::test_crate::cli::info_capacity_options_reach_the_reader
    - gmeow_gts::test_crate::cli::info_names_parity_damage_and_stays_silent_on_a_verified_parity_frame
    - gmeow_gts::test_crate::cli::info_names_the_parity_repair_findings_of_a_span
    - gmeow_gts::test_crate::cli::repair_writes_accepted_repairs_and_exits_1_when_one_fails
    - gmeow_gts::test_crate::cli::repair_refuses_an_existing_output
  examples:
    - gmeow_gts::v2::reader::read_wire
depends:
  - cap:v2-parity-recovery
  - cap:v2-wire-reader
---

# The gts command line

## Purpose

A person or a script runs `gts` with a command name and arguments. The tool selects the command from its first argument, answers a request for help or an unknown command in the language of the caller with an exit status a script can rely on, and for a version 2 file reports what the wire reader observed and writes the repaired copy.

## Contract

**Help.** The command `help`, and the options `-h` and `--help`, print the usage text on standard output and exit 0. The text lists the commands, including `from-nq`.
<!-- raf:tested-by gmeow_gts::test_crate::cli::localized_help_and_unknown_command -->

**Unknown command.** A first argument that names no command prints a message that names it, followed by the usage text, on standard error and exits 2. A call with no command prints the usage text on standard error and exits 2.
<!-- raf:tested-by gmeow_gts::test_crate::cli::localized_help_and_unknown_command -->

**Language.** The usage text and the unknown-command message are in English, Canadian French or Simplified Chinese. The language comes from the first non-empty of `GTS_LANG`, `LC_ALL`, `LC_MESSAGES` and `LANG`, and any other value gives English.
<!-- raf:tested-by gmeow_gts::test_crate::cli::localized_help_and_unknown_command -->

**Capacity options.** `gts info` and `gts repair` accept leading options `--stored-bytes-per-frame`, `--decoded-bytes-per-frame`, `--decoded-bytes-per-read` and `--items-per-read`, each followed by a non-negative integer that replaces that limit of the default read capacity. The reader uses the limits, so a read that the default accepts can report a refusal under a lower limit.
<!-- raf:tested-by gmeow_gts::test_crate::cli::info_capacity_options_reach_the_reader -->

**Judgement of a parity frame.** `gts info` names a parity frame that is damaged, as `parity_damaged` at its item, and says nothing of a parity frame that is verified. Any finding makes the exit status 1.
<!-- raf:tested-by gmeow_gts::test_crate::cli::info_names_parity_damage_and_stays_silent_on_a_verified_parity_frame -->

**Repair findings.** `gts info` names the repair findings of a span at the item of its parity frame: the failing data shards with their reason and count, the shard that no failing item explains, and the span that is repaired.
<!-- raf:tested-by gmeow_gts::test_crate::cli::info_names_the_parity_repair_findings_of_a_span -->

**Repair.** `gts repair FILE -o OUT` writes the repaired copy of the read to a new file and reports each repair and each failed repair on standard error. It exits 0 when no repair failed and reading did not stop, whether or not a repair was made. It exits 1 when a repair failed or the read stopped at a framing failure or the item limit, and 2 when the repaired copy cannot be written. A file with no accepted repair writes no output, which includes a file whose only repair failed.
<!-- raf:tested-by gmeow_gts::test_crate::cli::repair_writes_accepted_repairs_and_exits_1_when_one_fails -->

## Usage

Run `gts help` for the commands, and set `GTS_LANG` to `fr_CA` or `zh_CN` to choose a language for one run. Run `gts info [capacity options] FILE...` to report each file and `gts repair [capacity options] FILE -o OUT` to write the repaired copy of one file. A file of the first generation is reported by the first-generation ledger. The library form of the second-generation report is `gmeow_gts::v2::reader::read_wire`, which both commands call.

## Examples

`GTS_LANG=fr_CA gts help` prints the usage text that begins with the French word for usage, and `gts no-such-command` exits 2 and names the command. Running `gts info` on a vector whose parity frame has a foreign anchor reports the damaged item and exits 1, and `gts repair` on a vector with one repairable span reports the repair and writes the repaired file.

## Constraints

- A capacity option whose value is not an integer is a usage error with exit 2.
<!-- raf:tested-by gmeow_gts::test_crate::cli::info_capacity_options_reach_the_reader -->
- `gts repair` refuses an output path that exists, so it never overwrites a file, including the file it reads. It exits 1 and leaves the file as it was.
<!-- raf:tested-by gmeow_gts::test_crate::cli::repair_refuses_an_existing_output -->

## Explanation

One usage text per language, selected once from the environment, keeps every refusal of a malformed command line the same, and an exit status of 2 separates a bad invocation from a damaged input. Reporting and repairing share one read, so the repair that `gts repair` writes is the repair that `gts info` names, and refusing an existing output keeps a repair from destroying the damaged original that a second attempt may need.

## Verification

The tests run the built binary. One runs `help` and an unknown command under each of three locale settings. The others run `info` and `repair` against published vectors of the durability corpus and check the report text, the output file and the exit status.

<!-- raf:generated:verification-matrix -->
| Item | Kind | Section |
| --- | --- | --- |
| `gmeow_gts::test_crate::cli::info_capacity_options_reach_the_reader` | test | [Contract](#contract), [Constraints](#constraints) |
| `gmeow_gts::test_crate::cli::info_names_parity_damage_and_stays_silent_on_a_verified_parity_frame` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::cli::info_names_the_parity_repair_findings_of_a_span` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::cli::localized_help_and_unknown_command` | test | [Contract](#contract) |
| `gmeow_gts::test_crate::cli::repair_refuses_an_existing_output` | test | [Constraints](#constraints) |
| `gmeow_gts::test_crate::cli::repair_writes_accepted_repairs_and_exits_1_when_one_fails` | test | [Contract](#contract) |
| `gmeow_gts::v2::reader::read_wire` | doctest | [Usage](#usage) |
<!-- raf:generated:end -->
