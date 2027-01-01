// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes

/** The typed file result of a read of a GTS v2 input (P7 1.1 and 1.2). */

/** The P7 `visible` of a file result. */
sealed interface Visible

/** The `visible` variant `complete`, carrying its unauthenticated suppress count. */
data class CompleteVisibility(val unauthenticatedSuppress: Int) : Visible

/** The `visible` variant `incomplete`. */
data class IncompleteVisibility(val unfoldedSuppress: Int, val unopenedSealed: Int, val unauthenticatedSuppress: Int) : Visible

/** A `frame_result` with the findings that stand in its list. */
data class FrameRecord(val result: FrameResult, val findings: List<FindingRecord>)

/** A `segment_result` with its frames and the findings that stand in its list. */
data class SegmentRecord(val result: SegmentResult, val frames: List<FrameRecord>, val findings: List<FindingRecord>)

/**
 * The P7 `file_result` (tag `2`) of a second-generation read. `contentDigest` is null when it is
 * absent. `end` is the coverage's [FileEnd].
 */
data class FileResult(
    val segments: List<SegmentRecord>,
    val findings: List<FindingRecord>,
    val contentDigest: ByteString?,
    val visible: Visible,
    val end: FileEnd,
    val leftOut: ULong,
)

private val FRAMING_CODES = setOf("torn_tail", "undelimitable_input")

private fun runsToEnd(findings: List<ContentFinding>, code: String, inputSize: Long): Boolean =
    findings.any {
        val offset = it.offset
        val length = it.length
        it.code == code && offset != null && length != null && offset + length == inputSize
    }

/** Returns the first `end` of P7 1.2 that holds, for a file with no segment. */
private fun noSegmentEnd(findings: List<ContentFinding>, inputSize: Long): FileEnd {
    if (findings.any { it.code == "read_failed" || (it.code == "exceeds_capacity" && (it.reason == "item_count" || it.reason == "nesting_depth")) }) return FileEnd.NOT_READ
    if (runsToEnd(findings, "undelimitable_input", inputSize)) return FileEnd.UNDELIMITABLE
    if (runsToEnd(findings, "torn_tail", inputSize)) return FileEnd.TORN
    // A file with no segment has no last segment, so no commit holds.
    return FileEnd.NO_COMMIT
}

private fun visibleOf(visibility: Visibility?): Visible =
    when {
        visibility == null -> CompleteVisibility(0)
        visibility.complete -> CompleteVisibility(visibility.unauthenticatedSuppress)
        else -> IncompleteVisibility(visibility.unfoldedSuppress, visibility.unopenedSealed, visibility.unauthenticatedSuppress)
    }

/**
 * Returns the P7 `file_result` of a read of `data` made with `capacity`. Throws
 * [IllegalStateException] for a first-generation file, which keeps its legacy result.
 */
fun fileResult(read: ContentRead, data: WireBytes, capacity: ContentCapacity, profiles: List<Pair<ULong, ULong>> = emptyList(), boundary: () -> Unit = {}): FileResult {
    check(read.wire.opening.decision != Dispatch.FIRST_GENERATION) {
        "a first-generation file keeps its legacy result, which is not built here"
    }
    if (read.wire.segments.isEmpty()) {
        check(read.findings.none { it.segment != null }) { "a file with no segment carries a segment finding" }
        return FileResult(
            segments = emptyList(),
            // A first item that no segment opens: the charge of a scan candidate that the total refuses stands in the file's list.
            findings = sortFindings(read.findings.map { findingRecord(it) } + listOfNotNull(read.wire.opening.refusal?.let { totalDecodedRecord(0, it.offset, RESYNC_MAX.toLong(), it.count) })),
            contentDigest = null,
            visible = CompleteVisibility(0),
            end = noSegmentEnd(read.findings, data.size),
            // Every torn tail is left out of the fold (P7, 1.2); a file with no segment has no frame,
            // item or damaged region to count.
            leftOut = read.findings.count { it.code == "torn_tail" }.toULong(),
        )
    }
    val coverage = checkNotNull(read.coverage) { "a second-generation read states no coverage" }
    val segments =
        segmentResults(read, data, capacity).mapIndexed { ordinal, opener ->
            val results = frameResults(read, ordinal)
            val wires = read.wire.segments[ordinal].frames
            check(results.size == wires.size) { "every frame has one result" }
            boundary()
            val profile = profileFindings(read, ordinal, capacity, profiles).groupBy { it.position }
            val positions = wires.mapTo(HashSet()) { it.position }
            val closing = profile.filterKeys { it !in positions }.values.flatten()
            SegmentRecord(
                opener,
                results.indices.map {
                    val core = frameFindings(read, ordinal, wires[it])
                    FrameRecord(results[it], sortFindings(core + profile[wires[it].position].orEmpty()))
                },
                sortFindings(segmentFindings(read, ordinal) + closing),
            )
        }
    return FileResult(
        segments = segments,
        findings =
            framingFindings(read) +
                read.findings.filter { it.segment == null && it.code !in FRAMING_CODES }.map { findingRecord(it, read) },
        contentDigest = read.fold?.contentDigest,
        visible = visibleOf(read.visibility),
        end = coverage.end,
        leftOut = coverage.leftOut,
    )
}
