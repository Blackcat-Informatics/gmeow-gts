---
# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: CC-BY-4.0
type: Change
id: change:c-abi-v2-read-bindings
title: "Add the version 2 read report to the language bindings"
description: "Adds the version 2 read operation to the C++, .NET, Lua, Julia, PHP, R, Ruby and Swift bindings over the C ABI export, and keeps the capability implementing until each binding passes its checks."
changes: [cap:c-abi-v2-read]
affects:
  - cap:c-abi-v2-read#contract
contract_effect: changes
items: []
---

## Summary

The C ABI export `gts_v2_read_json` and its report are wrapped by each language binding. The C++ and Lua bindings are built and smoke-tested here. The .NET, Julia, PHP, R, Ruby and Swift bindings are written but not built on the development host, so their first run is the hosted checks. The capability remains `implementing` until those checks pass and the results table is complete.
