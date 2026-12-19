<!-- SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca> -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0 -->

# GTS v2 engine matrix

Measured state of each engine against the v2 suite parts, restricted to the 2308 records of a selection whose sorted job IDs have SHA-256 digest `396899ba1a5b5cee2a185c278ab1066ccace69a7a73eaf2704c78ddc6b374eac`. Unmatched records are the mismatched records plus the records with no observation (not run). A cell reads `not measured` when no observations were supplied for that engine. This table records measured state and does not state that the suite is accepted. Worked fixtures appear only in the CSV report.

Suite revision `e0ad3732ea132de16ec281cae4d3ba6747034527bf879e078b2c848a90a9be13`. Fixture pin `289be234c418166f627c75d10f9e1f2c57e3909e313784d748f282bada001205`.

| Engine | Suite | Selected | Matched | Unmatched | Unmatched by cause |
| --- | --- | ---: | ---: | ---: | --- |
| rust | P1 | 1461 | not measured | not measured | not measured |
| rust | P2 | 28 | not measured | not measured | not measured |
| rust | P3 | 461 | not measured | not measured | not measured |
| rust | P4 | 84 | not measured | not measured | not measured |
| rust | P5 | 105 | not measured | not measured | not measured |
| rust | P6 | 3 | not measured | not measured | not measured |
| rust | P7 | 98 | not measured | not measured | not measured |
| rust | P8 | 21 | not measured | not measured | not measured |
| rust | P9 | 4 | not measured | not measured | not measured |
| rust | PF-bundle | 4 | not measured | not measured | not measured |
| rust | PF-container | 5 | not measured | not measured | not measured |
| rust | PF-dist | 14 | not measured | not measured | not measured |
| rust | PF-evidence | 2 | not measured | not measured | not measured |
| rust | PF-files | 4 | not measured | not measured | not measured |
| rust | PF-rollset | 10 | not measured | not measured | not measured |
| rust | PF-stream | 4 | not measured | not measured | not measured |
| python | P1 | 1461 | 1458 | 3 | read_result 3 |
| python | P2 | 28 | 27 | 1 | read_result 1 |
| python | P3 | 461 | 461 | 0 | none |
| python | P4 | 84 | 84 | 0 | none |
| python | P5 | 105 | 105 | 0 | none |
| python | P6 | 3 | 3 | 0 | none |
| python | P7 | 98 | 98 | 0 | none |
| python | P8 | 21 | 21 | 0 | none |
| python | P9 | 4 | 2 | 2 | malformed: invalid first_generation_result 2 |
| python | PF-bundle | 4 | 4 | 0 | none |
| python | PF-container | 5 | 5 | 0 | none |
| python | PF-dist | 14 | 14 | 0 | none |
| python | PF-evidence | 2 | 2 | 0 | none |
| python | PF-files | 4 | 4 | 0 | none |
| python | PF-rollset | 10 | 10 | 0 | none |
| python | PF-stream | 4 | 4 | 0 | none |
| go | P1 | 1461 | 1453 | 8 | read_result 8 |
| go | P2 | 28 | 27 | 1 | read_result 1 |
| go | P3 | 461 | 461 | 0 | none |
| go | P4 | 84 | 84 | 0 | none |
| go | P5 | 105 | 105 | 0 | none |
| go | P6 | 3 | 3 | 0 | none |
| go | P7 | 98 | 96 | 2 | error 2 |
| go | P8 | 21 | 19 | 2 | read_result 2 |
| go | P9 | 4 | 2 | 2 | malformed: invalid first_generation_result 2 |
| go | PF-bundle | 4 | 4 | 0 | none |
| go | PF-container | 5 | 5 | 0 | none |
| go | PF-dist | 14 | 14 | 0 | none |
| go | PF-evidence | 2 | 2 | 0 | none |
| go | PF-files | 4 | 4 | 0 | none |
| go | PF-rollset | 10 | 10 | 0 | none |
| go | PF-stream | 4 | 3 | 1 | error 1 |
| typescript | P1 | 1461 | 18 | 1443 | error 1442; read_result 1 |
| typescript | P2 | 28 | 2 | 26 | error 26 |
| typescript | P3 | 461 | 51 | 410 | error 409; read_result 1 |
| typescript | P4 | 84 | 3 | 81 | error 81 |
| typescript | P5 | 105 | 6 | 99 | error 99 |
| typescript | P6 | 3 | 0 | 3 | error 3 |
| typescript | P7 | 98 | 9 | 89 | error 88; read_result 1 |
| typescript | P8 | 21 | 0 | 21 | error 21 |
| typescript | P9 | 4 | 0 | 4 | malformed: invalid first_generation_result 2; error 2 |
| typescript | PF-bundle | 4 | 0 | 4 | error 4 |
| typescript | PF-container | 5 | 0 | 5 | error 5 |
| typescript | PF-dist | 14 | 0 | 14 | error 14 |
| typescript | PF-evidence | 2 | 0 | 2 | error 2 |
| typescript | PF-files | 4 | 0 | 4 | error 4 |
| typescript | PF-rollset | 10 | 0 | 10 | error 10 |
| typescript | PF-stream | 4 | 0 | 4 | error 4 |
| smalltalk | P1 | 1461 | 1458 | 3 | read_result 3 |
| smalltalk | P2 | 28 | 27 | 1 | read_result 1 |
| smalltalk | P3 | 461 | 461 | 0 | none |
| smalltalk | P4 | 84 | 84 | 0 | none |
| smalltalk | P5 | 105 | 105 | 0 | none |
| smalltalk | P6 | 3 | 3 | 0 | none |
| smalltalk | P7 | 98 | 98 | 0 | none |
| smalltalk | P8 | 21 | 21 | 0 | none |
| smalltalk | P9 | 4 | 2 | 2 | malformed: invalid first_generation_result 2 |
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
| kotlin | P9 | 4 | 2 | 2 | malformed: invalid first_generation_result 2 |
| kotlin | PF-bundle | 4 | 4 | 0 | none |
| kotlin | PF-container | 5 | 5 | 0 | none |
| kotlin | PF-dist | 14 | 14 | 0 | none |
| kotlin | PF-evidence | 2 | 2 | 0 | none |
| kotlin | PF-files | 4 | 4 | 0 | none |
| kotlin | PF-rollset | 10 | 10 | 0 | none |
| kotlin | PF-stream | 4 | 4 | 0 | none |
| cpp | P1 | 1461 | 1458 | 3 | read_result 3 |
| cpp | P2 | 28 | 27 | 1 | read_result 1 |
| cpp | P3 | 461 | 461 | 0 | none |
| cpp | P4 | 84 | 84 | 0 | none |
| cpp | P5 | 105 | 105 | 0 | none |
| cpp | P6 | 3 | 3 | 0 | none |
| cpp | P7 | 98 | 98 | 0 | none |
| cpp | P8 | 21 | 21 | 0 | none |
| cpp | P9 | 4 | 2 | 2 | malformed: invalid first_generation_result 2 |
| cpp | PF-bundle | 4 | 4 | 0 | none |
| cpp | PF-container | 5 | 5 | 0 | none |
| cpp | PF-dist | 14 | 14 | 0 | none |
| cpp | PF-evidence | 2 | 2 | 0 | none |
| cpp | PF-files | 4 | 4 | 0 | none |
| cpp | PF-rollset | 10 | 10 | 0 | none |
| cpp | PF-stream | 4 | 4 | 0 | none |
| dotnet | P1 | 1461 | 1458 | 3 | read_result 3 |
| dotnet | P2 | 28 | 27 | 1 | read_result 1 |
| dotnet | P3 | 461 | 461 | 0 | none |
| dotnet | P4 | 84 | 84 | 0 | none |
| dotnet | P5 | 105 | 105 | 0 | none |
| dotnet | P6 | 3 | 3 | 0 | none |
| dotnet | P7 | 98 | 98 | 0 | none |
| dotnet | P8 | 21 | 21 | 0 | none |
| dotnet | P9 | 4 | 2 | 2 | malformed: invalid first_generation_result 2 |
| dotnet | PF-bundle | 4 | 4 | 0 | none |
| dotnet | PF-container | 5 | 5 | 0 | none |
| dotnet | PF-dist | 14 | 14 | 0 | none |
| dotnet | PF-evidence | 2 | 2 | 0 | none |
| dotnet | PF-files | 4 | 4 | 0 | none |
| dotnet | PF-rollset | 10 | 10 | 0 | none |
| dotnet | PF-stream | 4 | 4 | 0 | none |
| php | P1 | 1461 | 1458 | 3 | read_result 3 |
| php | P2 | 28 | 27 | 1 | read_result 1 |
| php | P3 | 461 | 461 | 0 | none |
| php | P4 | 84 | 84 | 0 | none |
| php | P5 | 105 | 105 | 0 | none |
| php | P6 | 3 | 3 | 0 | none |
| php | P7 | 98 | 98 | 0 | none |
| php | P8 | 21 | 21 | 0 | none |
| php | P9 | 4 | 2 | 2 | malformed: invalid first_generation_result 2 |
| php | PF-bundle | 4 | 4 | 0 | none |
| php | PF-container | 5 | 5 | 0 | none |
| php | PF-dist | 14 | 14 | 0 | none |
| php | PF-evidence | 2 | 2 | 0 | none |
| php | PF-files | 4 | 4 | 0 | none |
| php | PF-rollset | 10 | 10 | 0 | none |
| php | PF-stream | 4 | 4 | 0 | none |
| lua | P1 | 1461 | 1458 | 3 | read_result 3 |
| lua | P2 | 28 | 27 | 1 | read_result 1 |
| lua | P3 | 461 | 461 | 0 | none |
| lua | P4 | 84 | 84 | 0 | none |
| lua | P5 | 105 | 105 | 0 | none |
| lua | P6 | 3 | 3 | 0 | none |
| lua | P7 | 98 | 98 | 0 | none |
| lua | P8 | 21 | 21 | 0 | none |
| lua | P9 | 4 | 2 | 2 | malformed: invalid first_generation_result 2 |
| lua | PF-bundle | 4 | 4 | 0 | none |
| lua | PF-container | 5 | 5 | 0 | none |
| lua | PF-dist | 14 | 14 | 0 | none |
| lua | PF-evidence | 2 | 2 | 0 | none |
| lua | PF-files | 4 | 4 | 0 | none |
| lua | PF-rollset | 10 | 10 | 0 | none |
| lua | PF-stream | 4 | 4 | 0 | none |
| swift | P1 | 1461 | 1458 | 3 | read_result 3 |
| swift | P2 | 28 | 27 | 1 | read_result 1 |
| swift | P3 | 461 | 461 | 0 | none |
| swift | P4 | 84 | 84 | 0 | none |
| swift | P5 | 105 | 105 | 0 | none |
| swift | P6 | 3 | 3 | 0 | none |
| swift | P7 | 98 | 98 | 0 | none |
| swift | P8 | 21 | 21 | 0 | none |
| swift | P9 | 4 | 2 | 2 | malformed: invalid first_generation_result 2 |
| swift | PF-bundle | 4 | 4 | 0 | none |
| swift | PF-container | 5 | 5 | 0 | none |
| swift | PF-dist | 14 | 14 | 0 | none |
| swift | PF-evidence | 2 | 2 | 0 | none |
| swift | PF-files | 4 | 4 | 0 | none |
| swift | PF-rollset | 10 | 10 | 0 | none |
| swift | PF-stream | 4 | 4 | 0 | none |
| ruby | P1 | 1461 | 1458 | 3 | read_result 3 |
| ruby | P2 | 28 | 27 | 1 | read_result 1 |
| ruby | P3 | 461 | 461 | 0 | none |
| ruby | P4 | 84 | 84 | 0 | none |
| ruby | P5 | 105 | 105 | 0 | none |
| ruby | P6 | 3 | 3 | 0 | none |
| ruby | P7 | 98 | 98 | 0 | none |
| ruby | P8 | 21 | 21 | 0 | none |
| ruby | P9 | 4 | 2 | 2 | malformed: invalid first_generation_result 2 |
| ruby | PF-bundle | 4 | 4 | 0 | none |
| ruby | PF-container | 5 | 5 | 0 | none |
| ruby | PF-dist | 14 | 14 | 0 | none |
| ruby | PF-evidence | 2 | 2 | 0 | none |
| ruby | PF-files | 4 | 4 | 0 | none |
| ruby | PF-rollset | 10 | 10 | 0 | none |
| ruby | PF-stream | 4 | 4 | 0 | none |
| r | P1 | 1461 | 1458 | 3 | read_result 3 |
| r | P2 | 28 | 27 | 1 | read_result 1 |
| r | P3 | 461 | 461 | 0 | none |
| r | P4 | 84 | 84 | 0 | none |
| r | P5 | 105 | 105 | 0 | none |
| r | P6 | 3 | 3 | 0 | none |
| r | P7 | 98 | 98 | 0 | none |
| r | P8 | 21 | 21 | 0 | none |
| r | P9 | 4 | 2 | 2 | malformed: invalid first_generation_result 2 |
| r | PF-bundle | 4 | 4 | 0 | none |
| r | PF-container | 5 | 5 | 0 | none |
| r | PF-dist | 14 | 14 | 0 | none |
| r | PF-evidence | 2 | 2 | 0 | none |
| r | PF-files | 4 | 4 | 0 | none |
| r | PF-rollset | 10 | 10 | 0 | none |
| r | PF-stream | 4 | 4 | 0 | none |
| julia | P1 | 1461 | not measured | not measured | not measured |
| julia | P2 | 28 | not measured | not measured | not measured |
| julia | P3 | 461 | not measured | not measured | not measured |
| julia | P4 | 84 | not measured | not measured | not measured |
| julia | P5 | 105 | not measured | not measured | not measured |
| julia | P6 | 3 | not measured | not measured | not measured |
| julia | P7 | 98 | not measured | not measured | not measured |
| julia | P8 | 21 | not measured | not measured | not measured |
| julia | P9 | 4 | not measured | not measured | not measured |
| julia | PF-bundle | 4 | not measured | not measured | not measured |
| julia | PF-container | 5 | not measured | not measured | not measured |
| julia | PF-dist | 14 | not measured | not measured | not measured |
| julia | PF-evidence | 2 | not measured | not measured | not measured |
| julia | PF-files | 4 | not measured | not measured | not measured |
| julia | PF-rollset | 10 | not measured | not measured | not measured |
| julia | PF-stream | 4 | not measured | not measured | not measured |
