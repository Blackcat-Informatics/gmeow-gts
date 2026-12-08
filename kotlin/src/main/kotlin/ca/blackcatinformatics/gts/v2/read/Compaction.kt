// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString

/** Write a P7 canonical segment from a whole-read fold. */

/** The coarse end of a whole read (P7 section 1.2). */
enum class FileEnd(val code: Int) {
    AT_AUTHENTICATED_COMMIT(1),
    AT_VALID_COMMIT(2),
    AFTER_COMMIT(3),
    NO_COMMIT(4),
    TORN(5),
    UNDELIMITABLE(6),
    NOT_READ(7),
    ;

    val text: String get() = name.lowercase()
}

/** The file-level coverage of the whole read that produced the fold; `leftOut` is a uint. */
data class ReadCoverage(val end: FileEnd, val leftOut: ULong) {
    val coversContent: Boolean get() = leftOut == 0uL && end.code < FileEnd.TORN.code
}

/** Why a compaction stopped. */
enum class CompactionCode(val wire: Int) {
    DAMAGED_FRAME(13),
    MISSING_DEPENDENCY(19),
    EXCEEDS_CAPACITY(20),
    OPAQUE_TERM(25),
    LABELLING_REFUSED(26),
    ;

    val text: String get() = name.lowercase()
}

/** The reason of a stopped compaction: a labelling refusal or one of the blob and total reasons. */
enum class CompactionReason(val wire: Int) {
    BLOB_LENGTH(14),
    BLOB_DIGEST(15),
    CHUNK(24),
    REFUSAL_WIDTH(32),
    REFUSAL_LIMIT(33),
    REFUSAL_SIZE(85),
    TOTAL_REBUILT(89),
    TOTAL_FORMED(90),
    REFUSAL_WEIGHT(91),
    REFUSAL_TERM_NODE(92),
    ;

    val text: String get() = name.lowercase()

    companion object {
        fun of(reason: RefusalReason): CompactionReason = valueOf(reason.name)
    }
}

/** The fold and observations from the same whole read. */
data class CompactionSource(
    val terms: TermPool,
    val lines: LineResult,
    val records: RecordFold,
    val values: Set<Pair<Int, TypedValue>>,
    val blobs: BlobSet,
    val declarations: List<BlobDeclaration>,
    val rebuilds: Map<BlobLocation, RebuildResult>,
    val coverage: ReadCoverage,
    val contentDigest: ByteString?,
    val blankPositions: Map<Int, Int>?,
    val formedRefused: Boolean = false,
    val labellingRefusal: RefusalReason? = null,
)

/** The outcome of a compaction: a [Written] file or a [Stopped] reason. */
sealed interface CompactionOutcome

class Written(val file: ByteArray) : CompactionOutcome

data class Stopped(val code: CompactionCode, val reason: CompactionReason? = null) : CompactionOutcome

class CompactionResult(val outcome: CompactionOutcome, val coverage: ReadCoverage) {
    /** Encodes the P7 compaction_result record. Coverage is delivered beside it. */
    fun encode(): ByteArray =
        when (outcome) {
            is Written -> CborOut.encode(listOf(1, outcome.file))
            is Stopped -> {
                val reason = outcome.reason
                CborOut.encode(listOf(2, outcome.code.wire, if (reason == null) listOf(1) else listOf(2, reason.wire)))
            }
        }
}

private fun failedBlob(declarations: List<BlobDeclaration>, rebuilds: Map<BlobLocation, RebuildResult>, length: ULong): Stopped {
    val rebuilt = declarations.filter { it.state != BlobState.EXTERNAL }.map { it to rebuilds[it.location] }
    check(rebuilt.isNotEmpty()) { "present blob lacks a folded declaration" }
    if (rebuilt.any { (_, outcome) -> outcome is RefusedRebuild }) {
        return Stopped(CompactionCode.EXCEEDS_CAPACITY, CompactionReason.TOTAL_REBUILT)
    }
    check(
        rebuilt.none { (item, outcome) -> outcome is UncheckedRebuild || (outcome == null && item.state == BlobState.UNCHECKED) },
    ) { "compaction requires whole-read rebuild outcomes" }
    val available =
        rebuilt.filter { (item, outcome) ->
            item.state == BlobState.COMPLETE || (outcome is IncompleteRebuild && outcome.allUnitsPresent)
        }
    if (available.isEmpty() && rebuilt.any { it.second != null }) return Stopped(CompactionCode.MISSING_DEPENDENCY, CompactionReason.CHUNK)
    if (available.any { (item, outcome) ->
            item.length != length || (outcome is IncompleteRebuild && outcome.reason == RebuildFailure.BLOB_LENGTH)
        }
    ) {
        return Stopped(CompactionCode.DAMAGED_FRAME, CompactionReason.BLOB_LENGTH)
    }
    return Stopped(CompactionCode.DAMAGED_FRAME, CompactionReason.BLOB_DIGEST)
}

/** The bytes of every present blob, or the reason a present blob has none. */
private class BlobBytes(val verified: Map<BlobName, ByteArray>, val stopped: Stopped? = null)

private fun blobBytes(source: CompactionSource): BlobBytes {
    val byName = LinkedHashMap<BlobName, MutableList<BlobDeclaration>>()
    for (declaration in source.declarations) byName.getOrPut(declaration.name) { ArrayList() }.add(declaration)
    val verified = LinkedHashMap<BlobName, ByteArray>()
    val entries =
        source.blobs.entries.sortedWith { left, right ->
            compareByteArrays(CborOut.encode(listOf(left.name.algorithm, left.name.digest.bytes)), CborOut.encode(listOf(right.name.algorithm, right.name.digest.bytes)))
        }
    for (entry in entries) {
        if (!entry.present) continue
        val declarations = byName[entry.name] ?: emptyList()
        val found = declarations.firstOrNull { it.state == BlobState.COMPLETE && it.length == entry.length }
        if (found == null) return BlobBytes(emptyMap(), failedBlob(declarations, source.rebuilds, entry.length))
        verified[entry.name] = checkNotNull(found.bytes()) { "verified blob declaration lacks its bytes" }
    }
    return BlobBytes(verified)
}

private fun write(source: CompactionSource, verified: Map<BlobName, ByteArray>, profile: ULong?): Written {
    val blankPositions = source.blankPositions
    val digest = source.contentDigest
    check(blankPositions != null && digest != null) { "admitted fold lacks its labelling" }
    val graph = canonicalGraph(source.terms, source.lines.lines, source.records, source.values, blankPositions)
    val writer = SegmentWriter(Header(profile = profile, canonical = 1uL), collectIndex = true, compress = true)
    val frames =
        canonicalBinaryFrames(graph.valueOctets, source.blobs, verified) + graph.frames() + canonicalRecordFrames(source.records, graph.termIds)
    for (frame in frames) writer.append(frame.kind, frame.content, frame.payload)
    writer.commit()
    val statistics =
        IndexStatistics(
            source.lines.lines.size,
            recordBodies(source.records, source.blobs, source.values).count(),
            blankPositions.size,
        )
    writer.appendIndex(statistics, digest.bytes)
    return Written(writer.toBytes(offsets = true, locator = true, parity = true))
}

/** Compacts the supplied fold and returns the source coverage beside the outcome. */
fun compact(source: CompactionSource, profile: ULong? = null): CompactionResult {
    val outcome: CompactionOutcome =
        if (source.formedRefused) {
            Stopped(CompactionCode.EXCEEDS_CAPACITY, CompactionReason.TOTAL_FORMED)
        } else if (source.lines.heldRows || source.records.heldRecords) {
            Stopped(CompactionCode.OPAQUE_TERM)
        } else if (source.labellingRefusal != null) {
            Stopped(CompactionCode.LABELLING_REFUSED, CompactionReason.of(source.labellingRefusal))
        } else {
            val blobs = blobBytes(source)
            blobs.stopped ?: write(source, blobs.verified, profile)
        }
    return CompactionResult(outcome, source.coverage)
}
