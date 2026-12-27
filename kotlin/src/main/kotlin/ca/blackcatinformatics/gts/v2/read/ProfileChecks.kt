// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Run the declared prefix of each profile's checks on the results of the core read (P7 R21). */
internal val profileCheckCounts = mapOf(1uL to 5uL, 2uL to 8uL, 3uL to 2uL, 4uL to 5uL, 5uL to 11uL, 6uL to 17uL, 7uL to ROLLSET_CHECKS)

internal class ProfileFindings(val profile: ULong, private val checks: ULong) {
    val records = ArrayList<FindingRecord>()

    fun includes(check: Int): Boolean = check.toULong() <= checks

    fun report(check: Int, position: Int? = null, count: ULong? = null) {
        if (includes(check)) {
            records.add(FindingRecord(46, null, position, null, null, count, SUBJECT_PROFILE to profile, step = 21, profileCheck = check))
        }
    }
}

internal fun profileFindings(
    read: ContentRead,
    ordinal: Int,
    capacity: ContentCapacity,
    profiles: List<Pair<ULong, ULong>>,
): List<FindingRecord> {
    val segment = read.wire.segments[ordinal]
    val profile = segment.opener.header?.profile ?: return emptyList()
    if (segment.opener.identifier == null) return emptyList()
    val checks = profiles.firstOrNull { it.first == profile }?.second
    if (checks == null || profile !in profileCheckCounts || (capacity.forward && profile != 3uL)) {
        return listOf(FindingRecord(48, null, null, null, null, null, SUBJECT_PROFILE to profile, step = 21))
    }
    val output = ProfileFindings(profile, checks)
    val valid = read.validCommits[ordinal].orEmpty()
    when (profile) {
        1uL -> distributionChecks(read, ordinal, output)
        2uL -> evidenceChecks(read, ordinal, valid, output)
        3uL -> {
            commitIntervals(segment, valid, 200) { position, count -> output.report(1, position, count) }
            if (checks >= 2uL) streamParity(segment, output)
        }
        4uL -> Unit // The breadth-first traversal completes these findings after its last nested read.
        5uL, 6uL -> {
            if (profile == 6uL && output.includes(14) && segment.opener.header?.canonical != null) output.report(14)
            if (read.wire.segments.indexOfLast { it.opener.identifier != null && it.opener.header?.profile == profile } == ordinal) {
                if (profile == 5uL) read.fold?.let { filesChecks(it, output) } else containerChecks(read, output)
            }
        }
        7uL -> {
            if (read.wire.segments.indexOfLast { it.opener.identifier != null && it.opener.header?.profile == profile } == ordinal) {
                rollsetChecks(read, output)
            }
        }
    }
    return output.records
}

private fun commitIntervals(segment: WireSegment, valid: Set<Int>, cadence: Int, report: (Int, ULong) -> Unit) {
    var count = 0
    var over = 0
    for (frame in segment.frames) {
        if (frame.transparent || frame.link.effectiveIdentifier == null) continue
        if (frame.position in valid) {
            if (count > cadence) report(over, count.toULong())
            count = 0
        } else {
            count++
            if (count == cadence + 1) over = frame.position
        }
    }
    if (count > cadence) report(over, count.toULong())
}

private fun evidenceChecks(
    read: ContentRead,
    ordinal: Int,
    valid: Set<Int>,
    output: ProfileFindings,
) {
    val segment = read.wire.segments[ordinal]
    if (ordinal > 0 && !read.lineages[ordinal].checked) output.report(1)
    if (!output.includes(2)) return
    commitIntervals(segment, valid, 1024) { position, count -> output.report(2, position, count) }
    if (!output.includes(3)) return
    val tail = read.findings.firstOrNull { it.segment == ordinal && it.code == "uncommitted_tail" }
    if (tail != null) output.report(3, tail.position, tail.count)
    if (!output.includes(4)) return
    val signatures = read.authentication[ordinal].signatures.toMap()
    for (frame in segment.frames) {
        if (frame.transparent || frame.link.effectiveIdentifier == null) continue
        val rows = signatures[frame.position].orEmpty()
        if (frame.frameType == COMMIT && frame.position in signatures) {
            val pinned = rows.filter { it.algorithm == 2uL }
            if (pinned.isEmpty()) output.report(4, frame.position)
            else if (output.includes(5) && pinned.none { it.authenticated }) output.report(5, frame.position)
        }
        if (!output.includes(6)) continue
        val other = rows.count { it.algorithm != 2uL }
        if (other != 0) output.report(6, frame.position, other.toULong())
    }
    if (!output.includes(7)) return
    val unsigned = read.visibility?.unauthenticatedSuppress ?: 0
    if (unsigned > 0 && read.wire.segments.indexOfLast { it.opener.identifier != null && it.opener.header?.profile == 2uL } == ordinal) {
        output.report(7, count = unsigned.toULong())
    }
    if (output.includes(8) && valid.isEmpty()) output.report(8)
}

private fun streamParity(segment: WireSegment, output: ProfileFindings) {
    val frames = segment.frames.associateBy { it.position }
    // P1 section 5.1 counts effective identifiers for commit intervals. Placement includes every ordinary frame.
    val finalOrdinary = segment.frames.lastOrNull { !it.transparent }?.position ?: return
    val damaged = segment.parity.findings.filter { it.code == "parity_damaged" }.mapTo(HashSet()) { it.position }
    var bytes = 0L
    for (position in 0 until finalOrdinary) {
        val span = segment.items[position]
        if (!span.inParityStream(frames[position])) continue
        val firstSpan = bytes / PARITY_SPAN_LENGTH
        bytes += span.end - span.offset
        val reached = bytes / PARITY_SPAN_LENGTH - firstSpan
        var missing = reached
        val candidates = minOf(reached, (segment.items.lastIndex - position).toLong()).toInt()
        for (distance in 1..candidates) {
            val parityPosition = position + distance
            val envelope = frames[parityPosition]?.envelope as? Frame ?: continue
            if (envelope.frameType != PARITY || parityPosition in damaged) continue
            val fields = readParityContent(Decoder(envelope.content.view, 0))
            val end = (firstSpan + distance) * PARITY_SPAN_LENGTH
            if (fields.first == (end - PARITY_SPAN_LENGTH).toULong() && fields.end == end.toULong()) missing--
        }
        if (missing > 0) output.report(2, position, missing.toULong())
    }
}

private fun distributionChecks(read: ContentRead, ordinal: Int, output: ProfileFindings) {
    val canonical = read.canonical[ordinal]
    if (!canonical.claimed || canonical.structure.state == CheckStatus.FAILED || canonical.labelling.state == CheckStatus.FAILED) output.report(1)
    if (!output.includes(2)) return
    if (read.wire.segments.size > 1) output.report(2, count = read.wire.segments.size.toULong())
    if (!output.includes(3)) return
    val ceiling = 1uL shl 26
    for (wire in read.wire.segments[ordinal].frames) {
        val frame = wire.envelope as? Frame ?: continue
        if (frame.decodedLength > ceiling) output.report(3, wire.position, frame.decodedLength)
        if (output.includes(4)) frame.payloadFields().oversizedElement(ceiling)?.let { output.report(4, wire.position, it) }
        if (output.includes(5) && (frame.frameType == 17uL || frame.frameType == 18uL)) output.report(5, wire.position)
    }
}
