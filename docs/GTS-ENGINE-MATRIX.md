<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GTS v2 engine matrix

Measured state of each engine against all 5034 jobs of the v2 suite plan, one row per engine and suite part. The generator writes every row from the observations of the engines; no row is written by hand. A job is matched when the engine's observation equals the vector's expectation in every compared field. Unmatched jobs are the mismatched jobs plus the jobs with no observation. A job with no observation counts as unmatched with the cause `not run`: the engine has no observer for it, or the observer cannot compute its fields. An engine with no observations at all has every job `not run`. This table records measured state and does not state that the suite is accepted. Worked fixtures appear only in the CSV report. The `rust` row measures the core through the C ABI, not the Rust crate's own public API, which has no whole-corpus run.

Suite revision `e0ad3732ea132de16ec281cae4d3ba6747034527bf879e078b2c848a90a9be13`. Fixture pin `289be234c418166f627c75d10f9e1f2c57e3909e313784d748f282bada001205`.

| Engine | Suite | Jobs | Matched | Unmatched | Unmatched by cause |
| --- | --- | ---: | ---: | ---: | --- |
| rust (core through the C ABI) | P1 | 1902 | 1454 | 448 | not run 444; read_result 4 |
| rust (core through the C ABI) | P10 | 336 | 0 | 336 | not run 336 |
| rust (core through the C ABI) | P11 | 61 | 0 | 61 | not run 61 |
| rust (core through the C ABI) | P12 | 194 | 0 | 194 | not run 194 |
| rust (core through the C ABI) | P2 | 233 | 26 | 207 | not run 207 |
| rust (core through the C ABI) | P3 | 577 | 455 | 122 | not run 122 |
| rust (core through the C ABI) | P4 | 130 | 73 | 57 | not run 57 |
| rust (core through the C ABI) | P5 | 290 | 89 | 201 | not run 201 |
| rust (core through the C ABI) | P6 | 130 | 3 | 127 | not run 127 |
| rust (core through the C ABI) | P7 | 556 | 90 | 466 | not run 466 |
| rust (core through the C ABI) | P8 | 171 | 21 | 150 | not run 150 |
| rust (core through the C ABI) | P9 | 128 | 4 | 124 | not run 124 |
| rust (core through the C ABI) | PF-bundle | 39 | 14 | 25 | not run 25 |
| rust (core through the C ABI) | PF-container | 61 | 2 | 59 | not run 59 |
| rust (core through the C ABI) | PF-dist | 39 | 10 | 29 | not run 29 |
| rust (core through the C ABI) | PF-evidence | 28 | 2 | 26 | not run 26 |
| rust (core through the C ABI) | PF-files | 81 | 31 | 50 | not run 50 |
| rust (core through the C ABI) | PF-rollset | 15 | 9 | 6 | not run 6 |
| rust (core through the C ABI) | PF-stream | 63 | 0 | 63 | not run 63 |
| python | P1 | 1902 | 1457 | 445 | not run 441; read_result 4 |
| python | P10 | 336 | 289 | 47 | not run 32; closing_item_findings 14; expected 1 |
| python | P11 | 61 | 44 | 17 | not run 17 |
| python | P12 | 194 | 73 | 121 | not run 121 |
| python | P2 | 233 | 28 | 205 | not run 205 |
| python | P3 | 577 | 461 | 116 | not run 116 |
| python | P4 | 130 | 84 | 46 | not run 46 |
| python | P5 | 290 | 105 | 185 | not run 185 |
| python | P6 | 130 | 3 | 127 | not run 127 |
| python | P7 | 556 | 98 | 458 | not run 458 |
| python | P8 | 171 | 21 | 150 | not run 150 |
| python | P9 | 128 | 4 | 124 | not run 124 |
| python | PF-bundle | 39 | 14 | 25 | not run 25 |
| python | PF-container | 61 | 47 | 14 | not run 14 |
| python | PF-dist | 39 | 14 | 25 | not run 25 |
| python | PF-evidence | 28 | 2 | 26 | not run 26 |
| python | PF-files | 81 | 40 | 41 | not run 41 |
| python | PF-rollset | 15 | 10 | 5 | not run 5 |
| python | PF-stream | 63 | 4 | 59 | not run 59 |
| go | P1 | 1902 | 1457 | 445 | not run 441; read_result 4 |
| go | P10 | 336 | 18 | 318 | not run 318 |
| go | P11 | 61 | 0 | 61 | not run 61 |
| go | P12 | 194 | 38 | 156 | not run 156 |
| go | P2 | 233 | 28 | 205 | not run 205 |
| go | P3 | 577 | 461 | 116 | not run 116 |
| go | P4 | 130 | 84 | 46 | not run 46 |
| go | P5 | 290 | 105 | 185 | not run 185 |
| go | P6 | 130 | 3 | 127 | not run 127 |
| go | P7 | 556 | 98 | 458 | not run 458 |
| go | P8 | 171 | 21 | 150 | not run 150 |
| go | P9 | 128 | 4 | 124 | not run 124 |
| go | PF-bundle | 39 | 14 | 25 | not run 25 |
| go | PF-container | 61 | 47 | 14 | not run 14 |
| go | PF-dist | 39 | 14 | 25 | not run 25 |
| go | PF-evidence | 28 | 2 | 26 | not run 26 |
| go | PF-files | 81 | 40 | 41 | not run 41 |
| go | PF-rollset | 15 | 10 | 5 | not run 5 |
| go | PF-stream | 63 | 4 | 59 | not run 59 |
| typescript | P1 | 1902 | 1457 | 445 | not run 441; read_result 4 |
| typescript | P10 | 336 | 0 | 336 | not run 336 |
| typescript | P11 | 61 | 0 | 61 | not run 61 |
| typescript | P12 | 194 | 0 | 194 | not run 194 |
| typescript | P2 | 233 | 28 | 205 | not run 205 |
| typescript | P3 | 577 | 461 | 116 | not run 116 |
| typescript | P4 | 130 | 84 | 46 | not run 46 |
| typescript | P5 | 290 | 105 | 185 | not run 185 |
| typescript | P6 | 130 | 3 | 127 | not run 127 |
| typescript | P7 | 556 | 98 | 458 | not run 458 |
| typescript | P8 | 171 | 21 | 150 | not run 150 |
| typescript | P9 | 128 | 4 | 124 | not run 124 |
| typescript | PF-bundle | 39 | 14 | 25 | not run 25 |
| typescript | PF-container | 61 | 47 | 14 | not run 14 |
| typescript | PF-dist | 39 | 14 | 25 | not run 25 |
| typescript | PF-evidence | 28 | 2 | 26 | not run 26 |
| typescript | PF-files | 81 | 40 | 41 | not run 41 |
| typescript | PF-rollset | 15 | 10 | 5 | not run 5 |
| typescript | PF-stream | 63 | 4 | 59 | not run 59 |
| smalltalk | P1 | 1902 | 0 | 1902 | not run 1902 |
| smalltalk | P10 | 336 | 0 | 336 | not run 336 |
| smalltalk | P11 | 61 | 0 | 61 | not run 61 |
| smalltalk | P12 | 194 | 0 | 194 | not run 194 |
| smalltalk | P2 | 233 | 0 | 233 | not run 233 |
| smalltalk | P3 | 577 | 0 | 577 | not run 577 |
| smalltalk | P4 | 130 | 0 | 130 | not run 130 |
| smalltalk | P5 | 290 | 0 | 290 | not run 290 |
| smalltalk | P6 | 130 | 0 | 130 | not run 130 |
| smalltalk | P7 | 556 | 0 | 556 | not run 556 |
| smalltalk | P8 | 171 | 0 | 171 | not run 171 |
| smalltalk | P9 | 128 | 0 | 128 | not run 128 |
| smalltalk | PF-bundle | 39 | 0 | 39 | not run 39 |
| smalltalk | PF-container | 61 | 0 | 61 | not run 61 |
| smalltalk | PF-dist | 39 | 0 | 39 | not run 39 |
| smalltalk | PF-evidence | 28 | 0 | 28 | not run 28 |
| smalltalk | PF-files | 81 | 0 | 81 | not run 81 |
| smalltalk | PF-rollset | 15 | 0 | 15 | not run 15 |
| smalltalk | PF-stream | 63 | 0 | 63 | not run 63 |
| kotlin | P1 | 1902 | 0 | 1902 | not run 1902 |
| kotlin | P10 | 336 | 0 | 336 | not run 336 |
| kotlin | P11 | 61 | 0 | 61 | not run 61 |
| kotlin | P12 | 194 | 0 | 194 | not run 194 |
| kotlin | P2 | 233 | 0 | 233 | not run 233 |
| kotlin | P3 | 577 | 0 | 577 | not run 577 |
| kotlin | P4 | 130 | 0 | 130 | not run 130 |
| kotlin | P5 | 290 | 0 | 290 | not run 290 |
| kotlin | P6 | 130 | 0 | 130 | not run 130 |
| kotlin | P7 | 556 | 0 | 556 | not run 556 |
| kotlin | P8 | 171 | 0 | 171 | not run 171 |
| kotlin | P9 | 128 | 0 | 128 | not run 128 |
| kotlin | PF-bundle | 39 | 0 | 39 | not run 39 |
| kotlin | PF-container | 61 | 0 | 61 | not run 61 |
| kotlin | PF-dist | 39 | 0 | 39 | not run 39 |
| kotlin | PF-evidence | 28 | 0 | 28 | not run 28 |
| kotlin | PF-files | 81 | 0 | 81 | not run 81 |
| kotlin | PF-rollset | 15 | 0 | 15 | not run 15 |
| kotlin | PF-stream | 63 | 0 | 63 | not run 63 |
| cpp | P1 | 1902 | 1454 | 448 | not run 444; read_result 4 |
| cpp | P10 | 336 | 0 | 336 | not run 336 |
| cpp | P11 | 61 | 0 | 61 | not run 61 |
| cpp | P12 | 194 | 0 | 194 | not run 194 |
| cpp | P2 | 233 | 26 | 207 | not run 207 |
| cpp | P3 | 577 | 455 | 122 | not run 122 |
| cpp | P4 | 130 | 73 | 57 | not run 57 |
| cpp | P5 | 290 | 89 | 201 | not run 201 |
| cpp | P6 | 130 | 3 | 127 | not run 127 |
| cpp | P7 | 556 | 90 | 466 | not run 466 |
| cpp | P8 | 171 | 21 | 150 | not run 150 |
| cpp | P9 | 128 | 4 | 124 | not run 124 |
| cpp | PF-bundle | 39 | 14 | 25 | not run 25 |
| cpp | PF-container | 61 | 2 | 59 | not run 59 |
| cpp | PF-dist | 39 | 10 | 29 | not run 29 |
| cpp | PF-evidence | 28 | 2 | 26 | not run 26 |
| cpp | PF-files | 81 | 31 | 50 | not run 50 |
| cpp | PF-rollset | 15 | 9 | 6 | not run 6 |
| cpp | PF-stream | 63 | 0 | 63 | not run 63 |
| dotnet | P1 | 1902 | 1454 | 448 | not run 444; read_result 4 |
| dotnet | P10 | 336 | 0 | 336 | not run 336 |
| dotnet | P11 | 61 | 0 | 61 | not run 61 |
| dotnet | P12 | 194 | 0 | 194 | not run 194 |
| dotnet | P2 | 233 | 26 | 207 | not run 207 |
| dotnet | P3 | 577 | 455 | 122 | not run 122 |
| dotnet | P4 | 130 | 73 | 57 | not run 57 |
| dotnet | P5 | 290 | 89 | 201 | not run 201 |
| dotnet | P6 | 130 | 3 | 127 | not run 127 |
| dotnet | P7 | 556 | 90 | 466 | not run 466 |
| dotnet | P8 | 171 | 21 | 150 | not run 150 |
| dotnet | P9 | 128 | 4 | 124 | not run 124 |
| dotnet | PF-bundle | 39 | 14 | 25 | not run 25 |
| dotnet | PF-container | 61 | 2 | 59 | not run 59 |
| dotnet | PF-dist | 39 | 10 | 29 | not run 29 |
| dotnet | PF-evidence | 28 | 2 | 26 | not run 26 |
| dotnet | PF-files | 81 | 31 | 50 | not run 50 |
| dotnet | PF-rollset | 15 | 9 | 6 | not run 6 |
| dotnet | PF-stream | 63 | 0 | 63 | not run 63 |
| php | P1 | 1902 | 1454 | 448 | not run 444; read_result 4 |
| php | P10 | 336 | 0 | 336 | not run 336 |
| php | P11 | 61 | 0 | 61 | not run 61 |
| php | P12 | 194 | 0 | 194 | not run 194 |
| php | P2 | 233 | 26 | 207 | not run 207 |
| php | P3 | 577 | 455 | 122 | not run 122 |
| php | P4 | 130 | 73 | 57 | not run 57 |
| php | P5 | 290 | 89 | 201 | not run 201 |
| php | P6 | 130 | 3 | 127 | not run 127 |
| php | P7 | 556 | 90 | 466 | not run 466 |
| php | P8 | 171 | 21 | 150 | not run 150 |
| php | P9 | 128 | 4 | 124 | not run 124 |
| php | PF-bundle | 39 | 14 | 25 | not run 25 |
| php | PF-container | 61 | 2 | 59 | not run 59 |
| php | PF-dist | 39 | 10 | 29 | not run 29 |
| php | PF-evidence | 28 | 2 | 26 | not run 26 |
| php | PF-files | 81 | 31 | 50 | not run 50 |
| php | PF-rollset | 15 | 9 | 6 | not run 6 |
| php | PF-stream | 63 | 0 | 63 | not run 63 |
| lua | P1 | 1902 | 1454 | 448 | not run 444; read_result 4 |
| lua | P10 | 336 | 0 | 336 | not run 336 |
| lua | P11 | 61 | 0 | 61 | not run 61 |
| lua | P12 | 194 | 0 | 194 | not run 194 |
| lua | P2 | 233 | 26 | 207 | not run 207 |
| lua | P3 | 577 | 455 | 122 | not run 122 |
| lua | P4 | 130 | 73 | 57 | not run 57 |
| lua | P5 | 290 | 89 | 201 | not run 201 |
| lua | P6 | 130 | 3 | 127 | not run 127 |
| lua | P7 | 556 | 90 | 466 | not run 466 |
| lua | P8 | 171 | 21 | 150 | not run 150 |
| lua | P9 | 128 | 4 | 124 | not run 124 |
| lua | PF-bundle | 39 | 14 | 25 | not run 25 |
| lua | PF-container | 61 | 2 | 59 | not run 59 |
| lua | PF-dist | 39 | 10 | 29 | not run 29 |
| lua | PF-evidence | 28 | 2 | 26 | not run 26 |
| lua | PF-files | 81 | 31 | 50 | not run 50 |
| lua | PF-rollset | 15 | 9 | 6 | not run 6 |
| lua | PF-stream | 63 | 0 | 63 | not run 63 |
| swift | P1 | 1902 | 1454 | 448 | not run 444; read_result 4 |
| swift | P10 | 336 | 0 | 336 | not run 336 |
| swift | P11 | 61 | 0 | 61 | not run 61 |
| swift | P12 | 194 | 0 | 194 | not run 194 |
| swift | P2 | 233 | 26 | 207 | not run 207 |
| swift | P3 | 577 | 455 | 122 | not run 122 |
| swift | P4 | 130 | 73 | 57 | not run 57 |
| swift | P5 | 290 | 89 | 201 | not run 201 |
| swift | P6 | 130 | 3 | 127 | not run 127 |
| swift | P7 | 556 | 90 | 466 | not run 466 |
| swift | P8 | 171 | 21 | 150 | not run 150 |
| swift | P9 | 128 | 4 | 124 | not run 124 |
| swift | PF-bundle | 39 | 14 | 25 | not run 25 |
| swift | PF-container | 61 | 2 | 59 | not run 59 |
| swift | PF-dist | 39 | 10 | 29 | not run 29 |
| swift | PF-evidence | 28 | 2 | 26 | not run 26 |
| swift | PF-files | 81 | 31 | 50 | not run 50 |
| swift | PF-rollset | 15 | 9 | 6 | not run 6 |
| swift | PF-stream | 63 | 0 | 63 | not run 63 |
| ruby | P1 | 1902 | 1454 | 448 | not run 444; read_result 4 |
| ruby | P10 | 336 | 0 | 336 | not run 336 |
| ruby | P11 | 61 | 0 | 61 | not run 61 |
| ruby | P12 | 194 | 0 | 194 | not run 194 |
| ruby | P2 | 233 | 26 | 207 | not run 207 |
| ruby | P3 | 577 | 455 | 122 | not run 122 |
| ruby | P4 | 130 | 73 | 57 | not run 57 |
| ruby | P5 | 290 | 89 | 201 | not run 201 |
| ruby | P6 | 130 | 3 | 127 | not run 127 |
| ruby | P7 | 556 | 90 | 466 | not run 466 |
| ruby | P8 | 171 | 21 | 150 | not run 150 |
| ruby | P9 | 128 | 4 | 124 | not run 124 |
| ruby | PF-bundle | 39 | 14 | 25 | not run 25 |
| ruby | PF-container | 61 | 2 | 59 | not run 59 |
| ruby | PF-dist | 39 | 10 | 29 | not run 29 |
| ruby | PF-evidence | 28 | 2 | 26 | not run 26 |
| ruby | PF-files | 81 | 31 | 50 | not run 50 |
| ruby | PF-rollset | 15 | 9 | 6 | not run 6 |
| ruby | PF-stream | 63 | 0 | 63 | not run 63 |
| r | P1 | 1902 | 1454 | 448 | not run 444; read_result 4 |
| r | P10 | 336 | 0 | 336 | not run 336 |
| r | P11 | 61 | 0 | 61 | not run 61 |
| r | P12 | 194 | 0 | 194 | not run 194 |
| r | P2 | 233 | 26 | 207 | not run 207 |
| r | P3 | 577 | 455 | 122 | not run 122 |
| r | P4 | 130 | 73 | 57 | not run 57 |
| r | P5 | 290 | 89 | 201 | not run 201 |
| r | P6 | 130 | 3 | 127 | not run 127 |
| r | P7 | 556 | 90 | 466 | not run 466 |
| r | P8 | 171 | 21 | 150 | not run 150 |
| r | P9 | 128 | 4 | 124 | not run 124 |
| r | PF-bundle | 39 | 14 | 25 | not run 25 |
| r | PF-container | 61 | 2 | 59 | not run 59 |
| r | PF-dist | 39 | 10 | 29 | not run 29 |
| r | PF-evidence | 28 | 2 | 26 | not run 26 |
| r | PF-files | 81 | 31 | 50 | not run 50 |
| r | PF-rollset | 15 | 9 | 6 | not run 6 |
| r | PF-stream | 63 | 0 | 63 | not run 63 |
| julia | P1 | 1902 | 1454 | 448 | not run 444; read_result 4 |
| julia | P10 | 336 | 0 | 336 | not run 336 |
| julia | P11 | 61 | 0 | 61 | not run 61 |
| julia | P12 | 194 | 0 | 194 | not run 194 |
| julia | P2 | 233 | 26 | 207 | not run 207 |
| julia | P3 | 577 | 455 | 122 | not run 122 |
| julia | P4 | 130 | 73 | 57 | not run 57 |
| julia | P5 | 290 | 89 | 201 | not run 201 |
| julia | P6 | 130 | 3 | 127 | not run 127 |
| julia | P7 | 556 | 90 | 466 | not run 466 |
| julia | P8 | 171 | 21 | 150 | not run 150 |
| julia | P9 | 128 | 4 | 124 | not run 124 |
| julia | PF-bundle | 39 | 14 | 25 | not run 25 |
| julia | PF-container | 61 | 2 | 59 | not run 59 |
| julia | PF-dist | 39 | 10 | 29 | not run 29 |
| julia | PF-evidence | 28 | 2 | 26 | not run 26 |
| julia | PF-files | 81 | 31 | 50 | not run 50 |
| julia | PF-rollset | 15 | 9 | 6 | not run 6 |
| julia | PF-stream | 63 | 0 | 63 | not run 63 |
