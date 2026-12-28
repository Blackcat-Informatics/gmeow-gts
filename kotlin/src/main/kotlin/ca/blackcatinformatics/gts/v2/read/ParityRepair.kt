// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.RegistryVersions

/** Confirm reconstructed bytes over disjoint runs of a segment (P5 section 7.2). */

/** Replacement bytes for a run of the input starting at `offset`. */
class ParityPatch(val offset: Long, val data: ByteArray)

/** A candidate repair of one parity span: the data and parity patches it proposes. */
data class SpanRepair(
    val position: Int,
    val count: Int,
    val digestsHold: Boolean,
    val data: List<ParityPatch>,
    val parity: List<ParityPatch>,
)

private fun bisectRight(values: List<Long>, target: Long): Int {
    var low = 0
    var high = values.size
    while (low < high) {
        val middle = (low + high) ushr 1
        if (target < values[middle]) high = middle else low = middle + 1
    }
    return low
}

private fun bisectLeft(values: List<Long>, target: Long, from: Int): Int {
    var low = from
    var high = values.size
    while (low < high) {
        val middle = (low + high) ushr 1
        if (values[middle] < target) low = middle + 1 else high = middle
    }
    return low
}

/** The copies of the segment's input and of its repaired candidate, with the boundaries of the input items. */
private class RunContext(
    val source: WireBytes,
    val working: WireBytes,
    val boundaries: Set<Long>,
    val openerEnd: Long,
    val registry: RegistryVersions,
    val budget: PayloadBudget,
)

private class RunResult(val examinedEnd: Long, val holds: Boolean, val lastOrdinary: ByteArray?)

/** Walks repaired items to the next surviving input boundary. */
private fun walkRun(start: Long, context: RunContext, firstPredecessor: ByteArray): RunResult {
    val working = context.working
    var predecessor = firstPredecessor
    var cursor = start
    var lastOrdinary: ByteArray? = null
    while (true) {
        val end =
            try {
                itemEnd(working, cursor)
            } catch (error: ItemFramingError) {
                return RunResult(error.examinedEnd, false, null)
            }
        if (cursor == 0L) {
            if (end != context.openerEnd || working.slice(0, end).compareTo(context.source.slice(0, end)) != 0) {
                return RunResult(end, false, null)
            }
        } else {
            if (cursor + 2 > working.size || working[cursor] != 0x8b.toByte() || working[cursor + 1] != 0x02.toByte()) {
                return RunResult(end, false, null)
            }
            val frame =
                try {
                    decodeFrameAt(working, cursor, context.registry.registry, context.registry.reader)
                } catch (_: FrameError) {
                    return RunResult(end, false, null)
                }
            if (!frame.computedIdentifier(predecessor).contentEquals(frame.identifier.bytes) ||
                !context.budget.recheck(frame, frame.frameType == SEALED_FRAME && lastFrameType(context.registry.reader) >= SEALED_FRAME)
            ) {
                return RunResult(end, false, null)
            }
            if (!frame.transparent) {
                predecessor = frame.identifier.bytes
                lastOrdinary = predecessor
            }
        }
        if (end in context.boundaries) return RunResult(end, true, lastOrdinary)
        cursor = end
    }
}

/** Checks the candidate copy once and propagates any failed run to its dependants. */
fun rejectedSpans(data: WireBytes, segment: WireSegment, repairs: List<SpanRepair>, budget: PayloadBudget, readerRegistry: ULong): Set<Int> {
    val rejected = HashSet<Int>()
    for (repair in repairs) {
        if (!repair.digestsHold) rejected.add(repair.position)
    }
    if (repairs.none { it.data.isNotEmpty() }) return rejected
    val first = segment.items.first().offset
    val end = segment.items.last().end
    val source = data.slice(first, end)
    val edits = repairs.flatMap { repair -> (repair.data + repair.parity).map { (it.offset - first) to it.data } }
    val working = source.patched(edits)
    val starts = segment.items.map { it.offset - first }
    val touched = HashMap<Int, MutableSet<Int>>()
    for (repair in repairs) {
        for (patch in repair.data) {
            val itemIndex = bisectRight(starts, patch.offset - first) - 1
            check(patch.offset + patch.data.size <= segment.items[itemIndex].end)
            touched.getOrPut(itemIndex) { HashSet() }.add(repair.position)
        }
    }

    val boundaries = HashSet<Long>(starts)
    boundaries.add(working.size)
    val originalHeads = HashMap<Int, ByteString>()
    for (frame in segment.frames) {
        val identifier = frame.link.effectiveIdentifier
        if (identifier != null) originalHeads[frame.position] = identifier
    }
    val opener = segment.opener
    val openerIdentifier = checkNotNull(opener.identifier) { "a parity repair needs a readable opener" }
    var predecessor = openerIdentifier.bytes
    val registry = RegistryVersions(checkNotNull(opener.header).registryVersion, readerRegistry)
    val context = RunContext(source, working, boundaries, opener.item.end - first, registry, budget)

    var runCount = 0
    var coveredUntil = 0
    var predecessorRun: Int? = null
    var failedSincePredecessor = false
    val runsBySpan = HashMap<Int, MutableSet<Int>>()
    val dependants = HashMap<Int, MutableSet<Int>>()
    for ((index, cursor) in starts.withIndex()) {
        if (index < coveredUntil) continue
        if (index !in touched) {
            val identifier = originalHeads[index]
            if (identifier != null) {
                predecessor = identifier.bytes
                predecessorRun = null
                failedSincePredecessor = false
            }
            continue
        }

        val result = walkRun(cursor, context, predecessor)
        coveredUntil = bisectLeft(starts, result.examinedEnd, index + 1)
        val participants = HashSet<Int>()
        for (position in index until coveredUntil) touched[position]?.let { participants.addAll(it) }
        val run = runCount
        runCount += 1
        for (span in participants) runsBySpan.getOrPut(span) { HashSet() }.add(run)
        dependants.getOrPut(run) { HashSet() }.addAll(participants)
        val earlier = predecessorRun
        if (earlier != null) dependants.getOrPut(earlier) { HashSet() }.addAll(participants)
        // Every failed run already removes its touching spans, so this prefix dependency can seed
        // removals without retaining all earlier failed runs.
        if (!result.holds || failedSincePredecessor) rejected.addAll(participants)
        if (!result.holds) {
            failedSincePredecessor = true
        } else if (result.lastOrdinary != null) {
            predecessor = result.lastOrdinary
            predecessorRun = run
            failedSincePredecessor = false
        }
    }

    val pending = ArrayDeque(rejected)
    while (pending.isNotEmpty()) {
        for (run in runsBySpan[pending.removeFirst()].orEmpty()) {
            for (span in dependants.remove(run).orEmpty()) {
                if (rejected.add(span)) pending.addLast(span)
            }
        }
    }
    return rejected
}
