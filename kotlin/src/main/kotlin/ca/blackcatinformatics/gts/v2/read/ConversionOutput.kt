// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString

/** Prepare the canonical candidate for the independent P9 result read. */

/**
 * The limits of one conversion: the source limits of P9 section 4, the labelling and formation
 * limits of the result read, and the two credits of the work budget (P7 section 2.2).
 */
@Suppress("LongParameterList")
data class ConversionCapacity(
    val storedBytesPerFrame: ULong = 1uL shl 26,
    val decodedBytesPerFrame: ULong = 1uL shl 26,
    val decodedBytesPerRead: ULong = 1uL shl 36,
    val itemsPerRead: ULong = 1uL shl 26,
    val labelledLines: ULong = 1uL shl 26,
    val labelledBytesPerRead: ULong = 1uL shl 37,
    val rebuiltBytesPerRead: ULong = 1uL shl 37,
    val formedBytesPerRead: ULong = 1uL shl 37,
    val labellingUnits: ULong = UINT_MAX,
    val cryptographicUnits: ULong = UINT_MAX,
) {
    /** The source limits of this capacity. */
    val source: SourceCapacity
        get() = SourceCapacity(storedBytesPerFrame, decodedBytesPerFrame, decodedBytesPerRead, itemsPerRead)
}

// Every L1 run of the converter outside compaction debits at tag 7 (P9 6).
private val CONVERTER_RELABEL: Map<Int, Int> = mapOf(3 to CONVERTER_LABELLING, 4 to CONVERTER_LABELLING, 6 to CONVERTER_LABELLING)

/** Returns the work budget of one conversion: the credits of its capacity. */
fun conversionBudget(capacity: ConversionCapacity, cancelled: (() -> Boolean)? = null): WorkBudget =
    WorkBudget(capacity.labellingUnits, capacity.cryptographicUnits, cancelled, CONVERTER_RELABEL)

class ConversionCandidate(val file: ByteArray, val expectedDigest: ByteArray, val source: FoldedSource) : PrepareResult

/** Counts P3 folded-frame contributions before assigning dictionary IDs. */
private fun canonicalFoldedSize(source: FoldedSource): Long {
    val reachable = dictionaryTerms(source.terms, source.lines.lines, source.records, source.values.map { it.first })
    val nested = reachable.values.count { it is Triple && reachable.getValue(it.obj) is Triple }
    // P9's record terms have dictionary IDs. A held blob has one declaration, and each typed
    // value appears once in the canonical term dictionary.
    return source.lines.lines.size.toLong() +
        source.records.bindings.size +
        source.records.suppression.size +
        source.blobs.entries.size +
        source.values.size +
        nested
}

/**
 * Reads, labels and compacts a legacy file for P9 result verification.
 *
 * The labelling of step 2 debits tag 7 and the labelling of the compaction of step 3 debits
 * tag 8, both against the labelling credit of `budget`. A debit that the credit cannot cover
 * throws [BudgetExhausted].
 */
fun prepareConversion(
    read: () -> ByteArray,
    capacity: ConversionCapacity = ConversionCapacity(),
    budget: WorkBudget? = null,
): PrepareResult {
    val source =
        when (val folded = foldSource(read, capacity.source)) {
            is ConversionStop -> return folded
            is FoldedSource -> folded
        }
    val credit = budget ?: conversionBudget(capacity)
    val labeller = FoldLabellingBudget(capacity.labelledLines, capacity.labelledBytesPerRead, UINT_MAX, credit)
    val labelled =
        try {
            labeller.labelFold(
                FoldContent(source.terms, source.lines, source.records, source.blobs, source.values),
                canonicalFoldedSize(source),
                CONVERTER_LABELLING,
            )
        } catch (_: FoldLabellingRefused) {
            return ConversionStop(ConversionReason.SOURCE_EXCEEDS_CAPACITY, 0)
        }
    // Compaction takes the labelling of step 2 as its own run of P7 4.3 step 1: the cached run
    // is debited again, at tag 8, before compaction starts.
    credit.labelling(CONVERTER_COMPACTION).replay(labelled.debits)
    val digest = labelled.contentDigest
    val outcome =
        compact(
            CompactionSource(
                terms = source.terms,
                lines = source.lines,
                records = source.records,
                values = source.values,
                blobs = source.blobs,
                declarations = source.declarations,
                rebuilds = emptyMap(),
                coverage = ReadCoverage(FileEnd.NO_COMMIT, 0uL),
                contentDigest = digest?.let { ByteString(it) },
                blankPositions = labelled.blankPositions,
            ),
        ).outcome
    return when (outcome) {
        is Stopped ->
            if (outcome.code == CompactionCode.LABELLING_REFUSED) {
                ConversionStop(ConversionReason.SOURCE_EXCEEDS_CAPACITY, 0)
            } else {
                ConversionStop(ConversionReason.CONTENT_MISMATCH, 0)
            }
        is Written -> ConversionCandidate(outcome.file, checkNotNull(digest), source)
    }
}
