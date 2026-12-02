// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2

/** A typed failure of a payload grammar: the reason of P1 section 6.3 and its offset from the start of the payload. */
internal data class TypedFailure(val reason: String, val offset: Int)
