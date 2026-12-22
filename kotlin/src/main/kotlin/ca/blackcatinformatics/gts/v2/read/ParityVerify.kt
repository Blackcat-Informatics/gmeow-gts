// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import java.io.ByteArrayOutputStream

/** Judge parity frames, shard digests, and unprotected bytes (P5 sections 6.6 and 6.7). */

private const val SHARD_DIGEST_SIZE = 16

/** P5 section 6.3 includes opaque items and damaged regions in the covered stream. */
internal fun Span.inParityStream(frame: WireFrame?): Boolean {
    val kind = (this as? Item)?.kind
    return frame?.transparent != true && kind != ItemKind.OFFSETS && kind != ItemKind.LOCATOR
}

/** The result of judging a parity frame: a usable span or a finding. */
sealed interface ParityJudgement

/**
 * A parity finding. `code` is one of `exceeds_capacity`, `damaged_frame`, `parity_damaged`,
 * `parity_stale`, `parity_mismatch`, `parity_unexplained`, `repair_failed`, `repaired` and
 * `unprotected_tail`; `reason` is a payload reason or one of `data`, `parity`, `too_many_erasures`
 * and `verify_failed`.
 */
data class ParityFinding(
    val code: String,
    val position: Int?,
    val reason: String? = null,
    val count: ULong? = null,
    val offset: Long? = null,
    val length: Long? = null,
) : ParityJudgement

data class SegmentParity(val findings: List<ParityFinding> = emptyList(), val futureGeometry: Set<Int> = emptySet())

/** A parity span whose table passed: the covered range `[first, end)`, its layout and the stored payload. */
class ParitySpan(val first: ULong, val end: ULong, val layout: ParityLayout, val payload: ByteArray) : ParityJudgement

private class ShardFailures(
    val dataDigests: List<ByteArray>,
    val parityDigests: List<ByteArray>,
    val parity: ByteArray,
    val data: Set<Int>,
    val parityIndices: Set<Int>,
    val unexplained: Set<Int>,
) {
    val stale: Boolean get() = data.isNotEmpty() && data == unexplained
}

private fun payloadFinding(frame: WireFrame, item: Item): ParityFinding {
    val check = frame.payload
    return ParityFinding(
        if (check.state == PayloadState.UNCHECKED) "exceeds_capacity" else "damaged_frame",
        frame.position,
        check.reason?.text,
        check.count,
        item.offset,
        item.end - item.offset,
    )
}

private fun bisectRight(values: List<Long>, target: Long): Int {
    var low = 0
    var high = values.size
    while (low < high) {
        val middle = (low + high) ushr 1
        if (target < values[middle]) high = middle else low = middle + 1
    }
    return low
}

private class ParityFrames(val data: WireBytes, val root: ByteArray, val newer: Boolean) {
    val starts = HashSet<ULong>()
    var short = false

    /** Determines whether a known parity frame supplies a usable table. */
    fun judge(frame: WireFrame, item: Item, predecessor: ByteArray): ParityJudgement? {
        val damaged = ParityFinding("parity_damaged", frame.position)
        if (frame.link.state == LinkState.BROKEN) return damaged
        val envelope = frame.envelope
        val raw =
            if (envelope is Frame) {
                envelope.content.bytes
            } else {
                val fields = frameFieldOffsets(data, item.offset)
                data.copyOfRange(fields[3], fields[4])
            }
        val content =
            try {
                readParityContent(Decoder(raw, 0))
            } catch (_: WireError) {
                return damaged
            }
        if (content.geometry > 1uL && newer && envelope is Frame) return null
        val span = content.span
        val repeated = short || content.first in starts
        starts.add(content.first)
        short = short || span in 1uL until PARITY_SPAN_LENGTH.toULong()
        if (repeated || frame.link.state != LinkState.LINKED || envelope !is Frame || content.geometry != 1uL ||
            content.first % PARITY_SPAN_LENGTH.toULong() != 0uL || span < 1uL || span > PARITY_SPAN_LENGTH.toULong() ||
            !content.anchor.contentEquals(predecessor)
        ) {
            return damaged
        }
        if (frame.payload.state == PayloadState.UNCHECKED) return payloadFinding(frame, item)
        val layout = parityLayout(span.toInt())
        val payload = envelope.storedPayload.view
        if (payload.size != layout.payloadLength.toLong() ||
            !validParityTable(payload, 0, payload.size, layout, TableClaim(root, content.tableDigest))) return damaged
        return ParitySpan(content.first, content.end, layout, envelope.storedPayload.bytes)
    }
}

private fun passes(frame: WireFrame?): Boolean {
    if (frame == null) return false
    val envelope = frame.envelope
    return envelope is Frame && frame.link.state == LinkState.LINKED &&
        (if (envelope.storage == null) frame.payload.state == PayloadState.VERIFIED else frame.payload.storedMatches == true)
}

/** The stream of items a parity span covers: their stream starts, input offsets and lengths, and the failed ones. */
private class CoveredStream {
    val starts = ArrayList<Long>()
    val offsets = ArrayList<Long>()
    val lengths = ArrayList<Long>()
    val failedStarts = ArrayList<Long>()
    val failedEnds = ArrayList<Long>()
    var end = 0L
}

/** A judged span with its shard failures and the position and input offset of its parity frame. */
private class SpanWork(val span: ParitySpan, val failures: ShardFailures, val covered: ByteArray, val position: Int, val parityOffset: Long)

/** A forward fold needs future geometry before the segment's payloads are all admitted. */
internal fun futureParity(segment: WireSegment, readerRegistry: ULong): SegmentParity {
    if ((segment.opener.header?.registryVersion ?: 0uL) <= readerRegistry) return SegmentParity()
    val future = segment.frames.filter { frame ->
        val envelope = frame.envelope
        frame.frameType == PARITY && frame.link.state != LinkState.BROKEN && envelope is Frame && try {
            readParityContent(Decoder(envelope.content.bytes, 0)).geometry > 1uL
        } catch (_: WireError) { false }
    }
    return SegmentParity(futureGeometry = future.mapTo(HashSet()) { it.position })
}

/** Judges parity on the input and verifies the candidate repairs separately; a `forward` read repairs nothing (P7 3.7, R9). */
fun checkParity(data: WireBytes, segment: WireSegment, budget: PayloadBudget, forward: Boolean = false, readerRegistry: ULong = DEFAULT_READER_REGISTRY): Pair<SegmentParity, List<ParityPatch>> {
    val findings = ArrayList<ParityFinding>()
    val future = HashSet<Int>()
    if (segment.frames.none { it.frameType == PARITY }) return Pair(SegmentParity(), emptyList())
    val opener = segment.opener
    val openerIdentifier = checkNotNull(opener.identifier) { "a parity segment needs a readable opener" }
    var predecessor = openerIdentifier.bytes
    val parityFrames = ParityFrames(data, predecessor, checkNotNull(opener.header).registryVersion > readerRegistry)
    val frames = HashMap<Int, WireFrame>()
    for (frame in segment.frames) frames[frame.position] = frame
    val firstOrdinary = segment.frames.firstOrNull { !it.transparent }
    val openerPasses = firstOrdinary != null && (firstOrdinary.link.state == LinkState.LINKED || firstOrdinary.link.state == LinkState.HEALED)
    val stream = CoveredStream()
    val repairs = ArrayList<SpanRepair>()
    var protectedEnd = 0L
    var judged = false
    for ((position, span) in segment.items.withIndex()) {
        val frame = frames[position]
        var anchorPredecessor = predecessor
        val effective = frame?.link?.effectiveIdentifier
        if (effective != null) predecessor = effective.bytes

        if (frame != null && frame.frameType == PARITY) {
            val item = span as Item
            if (position > 0 && segment.items[position - 1] is DamagedRegion) {
                // Resumption supplies the predecessor in the candidate's anchor.
                val parityEnvelope = frame.envelope as Frame
                val anchor = readParityContent(Decoder(parityEnvelope.content.bytes, 0)).anchor
                anchorPredecessor = anchor
                predecessor = anchor
            }
            val checked = parityFrames.judge(frame, item, anchorPredecessor)
            if (checked == null) {
                future.add(position)
                if (frame.payload.state != PayloadState.VERIFIED) findings.add(payloadFinding(frame, item))
                continue
            }
            judged = true
            if (checked is ParityFinding) {
                findings.add(checked)
            } else if (checked is ParitySpan) {
                if (frame.payload.state == PayloadState.DAMAGED) findings.add(ParityFinding("parity_damaged", position))
                val spanEnd = checked.end
                if (!(stream.starts.last().toULong() < spanEnd && spanEnd <= stream.end.toULong()) ||
                    (spanEnd - checked.first < PARITY_SPAN_LENGTH.toULong() && spanEnd != stream.end.toULong())
                ) {
                    findings.add(ParityFinding("parity_stale", position))
                    continue
                }
                val first = checked.first.toLong()
                val end = spanEnd.toLong()
                val covered = ByteArrayOutputStream()
                for (index in bisectRight(stream.starts, first) - 1 until bisectRight(stream.starts, end - 1)) {
                    val start = stream.starts[index]
                    val from = minOf(maxOf(first - start, 0), stream.lengths[index])
                    val to = minOf(end - start, stream.lengths[index])
                    if (to > from) data.forEachChunk(stream.offsets[index] + from, stream.offsets[index] + to, covered::write)
                }
                val coveredBytes = covered.toByteArray()
                val failures = shardFindings(coveredBytes, checked, position, stream, findings)
                if (!failures.stale) {
                    protectedEnd = maxOf(protectedEnd, end)
                    if (!forward && (failures.data != failures.unexplained || failures.parityIndices.isNotEmpty())) {
                        val repair = solveSpan(SpanWork(checked, failures, coveredBytes, position, item.offset), stream, data)
                        if (repair == null) {
                            findings.add(ParityFinding("repair_failed", position, "too_many_erasures"))
                        } else {
                            repairs.add(repair)
                        }
                    }
                }
            }
        }

        if (!span.inParityStream(frame)) continue
        stream.starts.add(stream.end)
        stream.offsets.add(span.offset)
        stream.lengths.add(span.end - span.offset)
        stream.end += span.end - span.offset
        if (!(if (position == 0) openerPasses else passes(frame))) {
            stream.failedStarts.add(stream.starts.last())
            stream.failedEnds.add(stream.end)
        }
    }

    val patches = ArrayList<ParityPatch>()
    if (repairs.isNotEmpty()) {
        val rejected = rejectedSpans(data, segment, repairs, budget, readerRegistry)
        for (repair in repairs) {
            if (repair.position in rejected) {
                findings.add(ParityFinding("repair_failed", repair.position, "verify_failed"))
            } else {
                patches.addAll(repair.data)
                patches.addAll(repair.parity)
                findings.add(ParityFinding("repaired", repair.position, count = repair.count.toULong()))
            }
        }
    }
    val unprotected = maxOf(protectedEnd, stream.lengths[0])
    if (judged && unprotected < stream.end) {
        val index = bisectRight(stream.starts, unprotected) - 1
        findings.add(
            ParityFinding(
                "unprotected_tail",
                null,
                offset = stream.offsets[index] + unprotected - stream.starts[index],
                length = stream.end - unprotected,
            ),
        )
    }
    return Pair(SegmentParity(findings, future), patches)
}

private fun shardFindings(covered: ByteArray, span: ParitySpan, position: Int, stream: CoveredStream, findings: MutableList<ParityFinding>): ShardFailures {
    val size = span.layout.shardLength
    val decoder = Decoder(span.payload, 0)
    decoder.record(3)
    val dataDigests = ArrayList<ByteArray>()
    repeat(decoder.array().toInt()) { dataDigests.add(decoder.bytes(SHARD_DIGEST_SIZE)) }
    val parityDigests = ArrayList<ByteArray>()
    repeat(decoder.array().toInt()) { parityDigests.add(decoder.bytes(SHARD_DIGEST_SIZE)) }
    val parity = decoder.bytes()
    val first = span.first.toLong()
    val failedData = HashSet<Int>()
    val unexplained = HashSet<Int>()
    for ((shardIndex, digest) in dataDigests.withIndex()) {
        val offset = shardIndex * size
        val shard = ByteArray(size)
        if (offset < covered.size) covered.copyInto(shard, 0, offset, minOf(offset + size, covered.size))
        if (!shardDigest(shard).contentEquals(digest)) {
            failedData.add(shardIndex)
            val start = first + offset
            val index = bisectRight(stream.failedEnds, start)
            if (index == stream.failedStarts.size || stream.failedStarts[index] >= start + size) unexplained.add(shardIndex)
        }
    }
    val failedParity = HashSet<Int>()
    for ((row, digest) in parityDigests.withIndex()) {
        if (!shardDigest(parity.copyOfRange(minOf(row * size, parity.size), minOf((row + 1) * size, parity.size))).contentEquals(digest)) {
            failedParity.add(row)
        }
    }
    if (failedData.isNotEmpty()) findings.add(ParityFinding("parity_mismatch", position, "data", failedData.size.toULong()))
    if (failedParity.isNotEmpty()) findings.add(ParityFinding("parity_mismatch", position, "parity", failedParity.size.toULong()))
    if (failedData.isNotEmpty() && unexplained == failedData) {
        findings.add(ParityFinding("parity_stale", position))
    } else if (unexplained.isNotEmpty()) {
        findings.add(ParityFinding("parity_unexplained", position, count = unexplained.size.toULong()))
    }
    return ShardFailures(dataDigests, parityDigests, parity, failedData, failedParity, unexplained)
}

private fun solveSpan(work: SpanWork, stream: CoveredStream, data: WireBytes): SpanRepair? {
    val span = work.span
    val failures = work.failures
    val size = span.layout.shardLength
    val solved = solveShards(work.covered, failures.parity, size, failures.data, failures.parityIndices) ?: return null
    var digestsHold = true
    val patches = ArrayList<ParityPatch>()
    val first = span.first.toLong()
    val spanEnd = span.end.toLong()
    for ((index, shard) in solved.data) {
        digestsHold = (shardDigest(shard).contentEquals(failures.dataDigests[index])) && digestsHold
        if (index in failures.unexplained) continue
        val start = first + index * size
        val end = minOf(start + size, spanEnd)
        for (part in bisectRight(stream.starts, start) - 1 until bisectRight(stream.starts, end - 1)) {
            val partStart = stream.starts[part]
            val left = maxOf(start, partStart)
            val right = minOf(end, partStart + stream.lengths[part])
            patches.add(ParityPatch(stream.offsets[part] + left - partStart, shard.copyOfRange((left - start).toInt(), (right - start).toInt())))
        }
    }
    val parityPatches = ArrayList<ParityPatch>()
    if (solved.parity.isNotEmpty()) {
        val payloadEnd = frameFieldOffsets(data, work.parityOffset)[8]
        val parityStart = payloadEnd - failures.parity.size
        for ((row, shard) in solved.parity) {
            digestsHold = (shardDigest(shard).contentEquals(failures.parityDigests[row])) && digestsHold
            parityPatches.add(ParityPatch(parityStart + row * size, shard))
        }
    }
    return SpanRepair(
        work.position,
        solved.data.size - failures.unexplained.size + solved.parity.size,
        digestsHold,
        patches,
        parityPatches,
    )
}
