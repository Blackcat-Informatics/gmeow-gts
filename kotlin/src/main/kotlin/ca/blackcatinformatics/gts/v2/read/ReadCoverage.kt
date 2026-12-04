// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Combine wire and fold observations for P7 section 1.2. */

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

private const val INDEX_FRAME = 15uL

private fun framingEnd(reason: FramingReason): FileEnd = if (reason == FramingReason.TORN_TAIL) FileEnd.TORN else FileEnd.UNDELIMITABLE

/** What a segment's fold observed: its opaque frames, its last commit and whether that commit authenticates. */
data class SegmentCoverage(val opaqueFrames: Int, val lastCommit: Int, val authenticatingCommit: Boolean)

private fun opaqueOrDamaged(span: Span): Boolean = span is DamagedRegion || (span is Item && span.kind == ItemKind.OPAQUE)

private fun fileEnd(wire: WireRead, last: SegmentCoverage?): FileEnd {
    if (wire.stopped) return FileEnd.NOT_READ
    val decision = wire.opening.decision
    if (wire.segments.isEmpty()) {
        if (decision == Dispatch.TORN_TAIL) return FileEnd.TORN
        if (decision == Dispatch.UNDELIMITABLE_INPUT) return FileEnd.UNDELIMITABLE
        return FileEnd.NO_COMMIT
    }
    val segment = wire.segments.last()
    val failure = segment.framingFailure?.failure
    if (failure != null) return framingEnd(failure)
    if (last == null || last.lastCommit == 0) return FileEnd.NO_COMMIT
    if (segment.frames.any { it.position > last.lastCommit && !it.transparent && it.frameType != INDEX_FRAME } ||
        (last.lastCommit + 1 until segment.items.size).any { opaqueOrDamaged(segment.items[it]) }
    ) {
        return FileEnd.AFTER_COMMIT
    }
    if (last.authenticatingCommit) return FileEnd.AT_AUTHENTICATED_COMMIT
    return FileEnd.AT_VALID_COMMIT
}

/** Reports omitted items and end for a second-generation whole read. */
fun fileCoverage(wire: WireRead, observations: Map<Int, SegmentCoverage>): ReadCoverage? {
    val decision = wire.opening.decision
    if (decision == Dispatch.FIRST_GENERATION) return null
    val prefix = wire.opening.damagedPrefix
    // Before the first opener there is no segment to contain a damaged region. A torn prefix
    // counts by its framing finding.
    var leftOut = if (decision == Dispatch.TORN_TAIL || (prefix != null && prefix.failure == FramingReason.TORN_TAIL)) 1 else 0
    for ((ordinal, segment) in wire.segments.withIndex()) {
        val observation = observations[ordinal]
        leftOut +=
            if (observation == null) {
                segment.items.size - 1
            } else {
                observation.opaqueFrames + segment.items.count { opaqueOrDamaged(it) }
            }
        // Resumptions record a damaged region as an item. An undelimitable suffix with no
        // resumption affects the file end.
        if (segment.framingFailure?.failure == FramingReason.TORN_TAIL) leftOut += 1
    }
    return ReadCoverage(fileEnd(wire, observations[wire.segments.size - 1]), leftOut.toULong())
}
