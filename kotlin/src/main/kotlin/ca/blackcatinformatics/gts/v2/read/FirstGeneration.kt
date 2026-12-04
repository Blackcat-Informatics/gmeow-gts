// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.foldSummaryJson
import ca.blackcatinformatics.gts.read as readFirstGeneration

/**
 * Returns the result of the first-generation reader on `data` in that reader's own form (P9-3): the fold summary
 * of the first-generation fold of the whole input, as UTF-8 text. A `first_and_second` reader hands the whole
 * input to this reader and returns its result unchanged; this generation does not read it.
 */
fun firstGenerationResult(data: ByteArray): ByteArray = firstGenerationResult(WireBytes.of(data))

internal fun firstGenerationResult(data: WireBytes): ByteArray =
    foldSummaryJson(readFirstGeneration(data)).toByteArray(Charsets.UTF_8)
