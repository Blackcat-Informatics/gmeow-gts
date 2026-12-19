<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GTS v2 engine matrix

Measured state of each engine against the v2 suite parts, restricted to the 2308 records of a selection whose sorted job IDs have SHA-256 digest `396899ba1a5b5cee2a185c278ab1066ccace69a7a73eaf2704c78ddc6b374eac`. Unmatched records are the mismatched records plus the records with no observation (not run). A cell reads `not measured` when no observations were supplied for that engine. This table records measured state and does not state that the suite is accepted. Worked fixtures appear only in the CSV report. The `rust` row measures the core through the C ABI, not the Rust crate's own public API, which has no whole-corpus run.

Suite revision `e0ad3732ea132de16ec281cae4d3ba6747034527bf879e078b2c848a90a9be13`. Fixture pin `289be234c418166f627c75d10f9e1f2c57e3909e313784d748f282bada001205`.

| Engine | Suite | Selected | Matched | Unmatched | Unmatched by cause |
| --- | --- | ---: | ---: | ---: | --- |
| rust (core through the C ABI) | P1 | 1461 | 1458 | 3 | read_result 3 |
| rust (core through the C ABI) | P2 | 28 | 28 | 0 | none |
| rust (core through the C ABI) | P3 | 461 | 461 | 0 | none |
| rust (core through the C ABI) | P4 | 84 | 84 | 0 | none |
| rust (core through the C ABI) | P5 | 105 | 105 | 0 | none |
| rust (core through the C ABI) | P6 | 3 | 3 | 0 | none |
| rust (core through the C ABI) | P7 | 98 | 98 | 0 | none |
| rust (core through the C ABI) | P8 | 21 | 21 | 0 | none |
| rust (core through the C ABI) | P9 | 4 | 4 | 0 | none |
| rust (core through the C ABI) | PF-bundle | 4 | 4 | 0 | none |
| rust (core through the C ABI) | PF-container | 5 | 5 | 0 | none |
| rust (core through the C ABI) | PF-dist | 14 | 14 | 0 | none |
| rust (core through the C ABI) | PF-evidence | 2 | 2 | 0 | none |
| rust (core through the C ABI) | PF-files | 4 | 4 | 0 | none |
| rust (core through the C ABI) | PF-rollset | 10 | 10 | 0 | none |
| rust (core through the C ABI) | PF-stream | 4 | 4 | 0 | none |
| python | P1 | 1461 | 1458 | 3 | read_result 3 |
| python | P2 | 28 | 28 | 0 | none |
| python | P3 | 461 | 461 | 0 | none |
| python | P4 | 84 | 84 | 0 | none |
| python | P5 | 105 | 105 | 0 | none |
| python | P6 | 3 | 3 | 0 | none |
| python | P7 | 98 | 98 | 0 | none |
| python | P8 | 21 | 21 | 0 | none |
| python | P9 | 4 | 4 | 0 | none |
| python | PF-bundle | 4 | 4 | 0 | none |
| python | PF-container | 5 | 5 | 0 | none |
| python | PF-dist | 14 | 14 | 0 | none |
| python | PF-evidence | 2 | 2 | 0 | none |
| python | PF-files | 4 | 4 | 0 | none |
| python | PF-rollset | 10 | 10 | 0 | none |
| python | PF-stream | 4 | 4 | 0 | none |
| go | P1 | 1461 | 1457 | 4 | read_result 4 |
| go | P2 | 28 | 28 | 0 | none |
| go | P3 | 461 | 461 | 0 | none |
| go | P4 | 84 | 84 | 0 | none |
| go | P5 | 105 | 105 | 0 | none |
| go | P6 | 3 | 3 | 0 | none |
| go | P7 | 98 | 98 | 0 | none |
| go | P8 | 21 | 21 | 0 | none |
| go | P9 | 4 | 4 | 0 | none |
| go | PF-bundle | 4 | 4 | 0 | none |
| go | PF-container | 5 | 5 | 0 | none |
| go | PF-dist | 14 | 14 | 0 | none |
| go | PF-evidence | 2 | 2 | 0 | none |
| go | PF-files | 4 | 4 | 0 | none |
| go | PF-rollset | 10 | 10 | 0 | none |
| go | PF-stream | 4 | 4 | 0 | none |
| typescript | P1 | 1461 | 1420 | 41 | error 34; read_result 7 |
| typescript | P2 | 28 | 17 | 11 | error 10; read_result 1 |
| typescript | P3 | 461 | 104 | 357 | error 350; read_result 7 |
| typescript | P4 | 84 | 9 | 75 | error 75 |
| typescript | P5 | 105 | 59 | 46 | error 39; read_result 7 |
| typescript | P6 | 3 | 2 | 1 | read_result 1 |
| typescript | P7 | 98 | 46 | 52 | error 48; read_result 4 |
| typescript | P8 | 21 | 0 | 21 | error 20; read_result 1 |
| typescript | P9 | 4 | 1 | 3 | malformed: invalid first_generation_result 2; error 1 |
| typescript | PF-bundle | 4 | 0 | 4 | error 4 |
| typescript | PF-container | 5 | 0 | 5 | error 5 |
| typescript | PF-dist | 14 | 0 | 14 | error 14 |
| typescript | PF-evidence | 2 | 0 | 2 | error 2 |
| typescript | PF-files | 4 | 0 | 4 | error 4 |
| typescript | PF-rollset | 10 | 0 | 10 | error 10 |
| typescript | PF-stream | 4 | 0 | 4 | error 4 |
| smalltalk | P1 | 1461 | 1458 | 3 | read_result 3 |
| smalltalk | P2 | 28 | 28 | 0 | none |
| smalltalk | P3 | 461 | 461 | 0 | none |
| smalltalk | P4 | 84 | 84 | 0 | none |
| smalltalk | P5 | 105 | 105 | 0 | none |
| smalltalk | P6 | 3 | 3 | 0 | none |
| smalltalk | P7 | 98 | 98 | 0 | none |
| smalltalk | P8 | 21 | 21 | 0 | none |
| smalltalk | P9 | 4 | 4 | 0 | none |
| smalltalk | PF-bundle | 4 | 4 | 0 | none |
| smalltalk | PF-container | 5 | 5 | 0 | none |
| smalltalk | PF-dist | 14 | 14 | 0 | none |
| smalltalk | PF-evidence | 2 | 2 | 0 | none |
| smalltalk | PF-files | 4 | 4 | 0 | none |
| smalltalk | PF-rollset | 10 | 10 | 0 | none |
| smalltalk | PF-stream | 4 | 4 | 0 | none |
| kotlin | P1 | 1461 | 1456 | 5 | read_result 5 |
| kotlin | P2 | 28 | 28 | 0 | none |
| kotlin | P3 | 461 | 461 | 0 | none |
| kotlin | P4 | 84 | 84 | 0 | none |
| kotlin | P5 | 105 | 105 | 0 | none |
| kotlin | P6 | 3 | 3 | 0 | none |
| kotlin | P7 | 98 | 98 | 0 | none |
| kotlin | P8 | 21 | 21 | 0 | none |
| kotlin | P9 | 4 | 4 | 0 | none |
| kotlin | PF-bundle | 4 | 4 | 0 | none |
| kotlin | PF-container | 5 | 5 | 0 | none |
| kotlin | PF-dist | 14 | 14 | 0 | none |
| kotlin | PF-evidence | 2 | 2 | 0 | none |
| kotlin | PF-files | 4 | 4 | 0 | none |
| kotlin | PF-rollset | 10 | 10 | 0 | none |
| kotlin | PF-stream | 4 | 4 | 0 | none |
| cpp | P1 | 1461 | 1458 | 3 | read_result 3 |
| cpp | P2 | 28 | 28 | 0 | none |
| cpp | P3 | 461 | 461 | 0 | none |
| cpp | P4 | 84 | 84 | 0 | none |
| cpp | P5 | 105 | 105 | 0 | none |
| cpp | P6 | 3 | 3 | 0 | none |
| cpp | P7 | 98 | 98 | 0 | none |
| cpp | P8 | 21 | 21 | 0 | none |
| cpp | P9 | 4 | 4 | 0 | none |
| cpp | PF-bundle | 4 | 4 | 0 | none |
| cpp | PF-container | 5 | 5 | 0 | none |
| cpp | PF-dist | 14 | 14 | 0 | none |
| cpp | PF-evidence | 2 | 2 | 0 | none |
| cpp | PF-files | 4 | 4 | 0 | none |
| cpp | PF-rollset | 10 | 10 | 0 | none |
| cpp | PF-stream | 4 | 4 | 0 | none |
| dotnet | P1 | 1461 | 1458 | 3 | read_result 3 |
| dotnet | P2 | 28 | 28 | 0 | none |
| dotnet | P3 | 461 | 461 | 0 | none |
| dotnet | P4 | 84 | 84 | 0 | none |
| dotnet | P5 | 105 | 105 | 0 | none |
| dotnet | P6 | 3 | 3 | 0 | none |
| dotnet | P7 | 98 | 98 | 0 | none |
| dotnet | P8 | 21 | 21 | 0 | none |
| dotnet | P9 | 4 | 4 | 0 | none |
| dotnet | PF-bundle | 4 | 4 | 0 | none |
| dotnet | PF-container | 5 | 5 | 0 | none |
| dotnet | PF-dist | 14 | 14 | 0 | none |
| dotnet | PF-evidence | 2 | 2 | 0 | none |
| dotnet | PF-files | 4 | 4 | 0 | none |
| dotnet | PF-rollset | 10 | 10 | 0 | none |
| dotnet | PF-stream | 4 | 4 | 0 | none |
| php | P1 | 1461 | 1458 | 3 | read_result 3 |
| php | P2 | 28 | 28 | 0 | none |
| php | P3 | 461 | 461 | 0 | none |
| php | P4 | 84 | 84 | 0 | none |
| php | P5 | 105 | 105 | 0 | none |
| php | P6 | 3 | 3 | 0 | none |
| php | P7 | 98 | 98 | 0 | none |
| php | P8 | 21 | 21 | 0 | none |
| php | P9 | 4 | 4 | 0 | none |
| php | PF-bundle | 4 | 4 | 0 | none |
| php | PF-container | 5 | 5 | 0 | none |
| php | PF-dist | 14 | 14 | 0 | none |
| php | PF-evidence | 2 | 2 | 0 | none |
| php | PF-files | 4 | 4 | 0 | none |
| php | PF-rollset | 10 | 10 | 0 | none |
| php | PF-stream | 4 | 4 | 0 | none |
| lua | P1 | 1461 | 1458 | 3 | read_result 3 |
| lua | P2 | 28 | 28 | 0 | none |
| lua | P3 | 461 | 461 | 0 | none |
| lua | P4 | 84 | 84 | 0 | none |
| lua | P5 | 105 | 105 | 0 | none |
| lua | P6 | 3 | 3 | 0 | none |
| lua | P7 | 98 | 98 | 0 | none |
| lua | P8 | 21 | 21 | 0 | none |
| lua | P9 | 4 | 4 | 0 | none |
| lua | PF-bundle | 4 | 4 | 0 | none |
| lua | PF-container | 5 | 5 | 0 | none |
| lua | PF-dist | 14 | 14 | 0 | none |
| lua | PF-evidence | 2 | 2 | 0 | none |
| lua | PF-files | 4 | 4 | 0 | none |
| lua | PF-rollset | 10 | 10 | 0 | none |
| lua | PF-stream | 4 | 4 | 0 | none |
| swift | P1 | 1461 | 1458 | 3 | read_result 3 |
| swift | P2 | 28 | 28 | 0 | none |
| swift | P3 | 461 | 461 | 0 | none |
| swift | P4 | 84 | 84 | 0 | none |
| swift | P5 | 105 | 105 | 0 | none |
| swift | P6 | 3 | 3 | 0 | none |
| swift | P7 | 98 | 98 | 0 | none |
| swift | P8 | 21 | 21 | 0 | none |
| swift | P9 | 4 | 4 | 0 | none |
| swift | PF-bundle | 4 | 4 | 0 | none |
| swift | PF-container | 5 | 5 | 0 | none |
| swift | PF-dist | 14 | 14 | 0 | none |
| swift | PF-evidence | 2 | 2 | 0 | none |
| swift | PF-files | 4 | 4 | 0 | none |
| swift | PF-rollset | 10 | 10 | 0 | none |
| swift | PF-stream | 4 | 4 | 0 | none |
| ruby | P1 | 1461 | 1458 | 3 | read_result 3 |
| ruby | P2 | 28 | 28 | 0 | none |
| ruby | P3 | 461 | 461 | 0 | none |
| ruby | P4 | 84 | 84 | 0 | none |
| ruby | P5 | 105 | 105 | 0 | none |
| ruby | P6 | 3 | 3 | 0 | none |
| ruby | P7 | 98 | 98 | 0 | none |
| ruby | P8 | 21 | 21 | 0 | none |
| ruby | P9 | 4 | 4 | 0 | none |
| ruby | PF-bundle | 4 | 4 | 0 | none |
| ruby | PF-container | 5 | 5 | 0 | none |
| ruby | PF-dist | 14 | 14 | 0 | none |
| ruby | PF-evidence | 2 | 2 | 0 | none |
| ruby | PF-files | 4 | 4 | 0 | none |
| ruby | PF-rollset | 10 | 10 | 0 | none |
| ruby | PF-stream | 4 | 4 | 0 | none |
| r | P1 | 1461 | 1458 | 3 | read_result 3 |
| r | P2 | 28 | 28 | 0 | none |
| r | P3 | 461 | 461 | 0 | none |
| r | P4 | 84 | 84 | 0 | none |
| r | P5 | 105 | 105 | 0 | none |
| r | P6 | 3 | 3 | 0 | none |
| r | P7 | 98 | 98 | 0 | none |
| r | P8 | 21 | 21 | 0 | none |
| r | P9 | 4 | 4 | 0 | none |
| r | PF-bundle | 4 | 4 | 0 | none |
| r | PF-container | 5 | 5 | 0 | none |
| r | PF-dist | 14 | 14 | 0 | none |
| r | PF-evidence | 2 | 2 | 0 | none |
| r | PF-files | 4 | 4 | 0 | none |
| r | PF-rollset | 10 | 10 | 0 | none |
| r | PF-stream | 4 | 4 | 0 | none |
| julia | P1 | 1461 | 1458 | 3 | read_result 3 |
| julia | P2 | 28 | 28 | 0 | none |
| julia | P3 | 461 | 461 | 0 | none |
| julia | P4 | 84 | 84 | 0 | none |
| julia | P5 | 105 | 105 | 0 | none |
| julia | P6 | 3 | 3 | 0 | none |
| julia | P7 | 98 | 98 | 0 | none |
| julia | P8 | 21 | 21 | 0 | none |
| julia | P9 | 4 | 4 | 0 | none |
| julia | PF-bundle | 4 | 4 | 0 | none |
| julia | PF-container | 5 | 5 | 0 | none |
| julia | PF-dist | 14 | 14 | 0 | none |
| julia | PF-evidence | 2 | 2 | 0 | none |
| julia | PF-files | 4 | 4 | 0 | none |
| julia | PF-rollset | 10 | 10 | 0 | none |
| julia | PF-stream | 4 | 4 | 0 | none |
