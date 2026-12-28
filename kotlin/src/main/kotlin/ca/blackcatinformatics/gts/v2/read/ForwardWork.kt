// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import java.util.PriorityQueue
import java.util.TreeMap
import java.util.TreeSet

/** R7 charges in wire order. A decided forward inner is charged before the next logical boundary. */
internal class ForwardDecoded(private val correction: DecodedCorrection? = null) {
    private data class Charge(val through: Long, val length: ULong?, val refusal: ULong?)
    private val charges = ArrayDeque<Charge>()
    private var recorded = 0L
    private var end = 0L
    private var next = correction?.index ?: 0L

    fun advanceTo(boundary: Long) {
        end = maxOf(end, boundary)
    }

    fun correctionAtNextCharge(): DecodedCorrection? = correction?.takeIf { it.index == recorded }

    fun record(length: ULong?, refusal: ULong?) {
        if (recorded >= next) charges.addLast(Charge(end, length, refusal))
        recorded++
    }

    fun through(boundary: Long, budget: PayloadBudget) {
        while (charges.isNotEmpty() && charges.first().through <= boundary) {
            val charge = charges.removeFirst()
            val before = budget.totalDecoded
            val sticky = budget.totalRefused
            val refused = if (charge.length != null) budget.chargeDecoded(charge.length) else before.takeIf { sticky }
            if (refused != charge.refusal) {
                check(correction == null) { "forward decoded limit changed twice" }
                throw DecodedCorrection(next, before, sticky)
            }
            next++
        }
    }
}

/** The first R7 refusal changed by preceding R11 charges. The total stays refused after this point. */
internal class DecodedCorrection(val index: Long, val total: ULong, val sticky: Boolean) : RuntimeException(null, null, false, false)

/** Immutable source offsets identify the nonce, ciphertext and encoded signature records throughout a read. */
internal class ForwardReceipts(storedLimit: ULong, projected: List<RecoveryRun>, displaced: List<ForwardSignature>) {
    private val results = TreeMap<Long, MutableMap<Any, Any?>>()
    // P7 §3.8 retains the preceding item, the lost item and a complete first successor.
    private val window = if (storedLimit > (Long.MAX_VALUE / 3 - RESYNC_MAX).toULong()) Long.MAX_VALUE else 3 * (storedLimit.toLong() + RESYNC_MAX)

    private val windows = TreeMap<Long, Long>()

    init { include(projected, displaced) }

    fun include(projected: List<RecoveryRun>, displaced: List<ForwardSignature>) = with(windows) {
        val spans = entries.map { it.key..it.value } + projected.map { it.start..it.lastEnd } + displaced.map { it.offset..it.through }
        clear()
        for (span in spans.sortedBy { it.first }) {
            val previous = lastEntry()
            if (previous != null && previous.value >= span.first) put(previous.key, maxOf(previous.value, span.last))
            else put(span.first, span.last)
        }
    }

    fun advance(end: Long) {
        results.headMap(end - window, false).clear()
    }

    @Suppress("UNCHECKED_CAST")
    fun <T> at(offset: Long, input: Any, operation: () -> T): T {
        if (offset !in results && (windows.floorEntry(offset)?.value ?: -1L) < offset) return operation()
        val entry = results.getOrPut(offset) { HashMap() }
        if (entry.containsKey(input)) return entry[input] as T
        return operation().also { entry[input] = it }
    }
}

internal inline fun <T> replayed(receipts: ForwardReceipts?, offset: Long, input: Any, crossinline operation: () -> T): T =
    if (receipts == null) operation() else receipts.at(offset, input) { operation() }

internal class ForwardSignature(
    val through: Long, val offset: Long, val opener: ByteString, val subject: ByteString, val records: List<Signature>,
)

private data class SignedSubject(val opener: ByteString, val subject: ByteString)

/**
 * With one recovered opener the inner delimitations stay in place. A paid frame can become visible at its
 * end, gain its witness at the next end, or lose that witness when more outer items consume its slot.
 * If a second opener can change the path, let the ordinary recovery walk decide each prefix.
 */
private class RecoveryChanges(data: WireBytes, val opener: Long, start: Long, last: Long, holdsSealed: Boolean) {
    private val nested = indexOfPattern(data, RESYNC_PATTERN, opener + 1, last) >= 0
    private val ends = TreeSet<Long>()
    private val slots = HashSet<ULong>()
    private var seen = start

    init {
        var offset = start
        var slot = 0uL
        var witness = false
        while (!nested && offset < last) {
            val end = try { itemEnd(data, offset, last) } catch (_: ItemFramingError) { break }
            slot++
            var paid = false
            if (data.octet(offset) == 0x8b && data.octet(offset + 1) == 2) {
                val fields = frameFieldOffsets(data, offset)
                paid = (holdsSealed && data.octet(fields.first()) == SEALED_FRAME.toInt()) ||
                    data.octet(fields[fields.lastIndex - 1]) != 0x80
            }
            if (paid) slots.add(slot)
            if (paid || witness) ends.add(end)
            witness = paid
            offset = end
        }
    }

    fun due(through: Long, remaining: ULong): Boolean {
        val next = ends.higher(seen)
        seen = through
        return nested || (next != null && next <= through) || remaining in slots
    }
}

internal class SegmentProgress(val opening: SegmentOpening?) {
    var frames = 0
    val outcomes = HashMap<Int, List<SignatureOutcome>>()
}

/**
 * R11 runs as each frame reaches the forward fold. R20 waits until every R11 operation at that logical
 * boundary has run. Only a still-replayable region shares primitive results between interpretations.
 */
internal class ForwardWork(
    private val data: WireBytes,
    private val capacity: ContentCapacity,
    private val marks: MarkLimits?,
    setup: ReadSetup,
    private val formed: FormedBudget,
    wire: WireRead,
) {
    private val verifier = setup.verifier
    private var decoded = wire.payloadBudget.forwardTrace
    val sealing = SealedRead(setup.budget, setup.sealing, HashMap(), if (decoded == null) wire.payloadBudget else PayloadBudget(capacity.storedBytesPerFrame, capacity.decodedBytesPerFrame, capacity.decodedBytesPerRead), capacity.decodedBytesPerFrame, wire.readerRegistry)
    private val runs = ArrayDeque(wire.forwardRecoveries.sortedBy { it.firstEnd })
    private class Baseline(val failed: Map<ByteString, Int>, val formed: FormedBudget, val innerDecoded: ULong)
    private class Cursor(val remaining: Iterator<PrefixRecovery>, var next: PrefixRecovery, val run: RecoveryRun) {
        var baseline: Baseline? = null
        var changes: RecoveryChanges? = null
    }
    private val recoveries = PriorityQueue(compareBy<Cursor> { it.next.through }.thenBy { it.next.opener.offset })
    private val baselines = HashMap<Pair<Long, Long>, Baseline>()
    private val displaced = ArrayDeque(wire.displacedChecks.sortedBy { it.through })
    private val pending = ArrayList<() -> Unit>()
    private var boundary = 0L
    private val budget = sealing.budget
    private val registry = wire.readerRegistry
    private val limits = WireLimits(capacity.itemsPerRead, capacity.storedBytesPerFrame, capacity.decodedBytesPerFrame, capacity.decodedBytesPerRead, true, marks)
    private val receipts = if (decoded == null && runs.isEmpty() && displaced.isEmpty()) null else ForwardReceipts(capacity.storedBytesPerFrame, wire.forwardRecoveries, wire.displacedChecks)

    init {
        wire.forwardRecoveries = emptyList()
        wire.displacedChecks = emptyList()
        sealing.replay = receipts
    }

    fun continueWith(wire: WireRead, correction: DecodedCorrection) {
        decoded = wire.payloadBudget.forwardTrace
        sealing.payloadBudget.restore(correction.total, correction.sticky)
        for (active in recoveries) active.baseline?.let { baselines[active.run.start to active.run.firstEnd] = it }
        recoveries.clear()
        runs.clear()
        displaced.clear()
        receipts?.include(wire.forwardRecoveries, wire.displacedChecks)
        for (run in wire.forwardRecoveries.sortedBy { it.firstEnd }) {
            if (run.lastEnd > boundary) runs.add(RecoveryRun(run.start, run.firstEnd, run.lastEnd, run.observations.filter { it.through > boundary }))
        }
        displaced.addAll(wire.displacedChecks.filter { it.through > boundary }.sortedBy { it.through })
        wire.forwardRecoveries = emptyList()
        wire.displacedChecks = emptyList()
    }

    fun afterChecks(action: () -> Unit) {
        pending.add(action)
    }

    fun flush() {
        for (verify in pending) verify()
        pending.clear()
    }

    private fun enter(end: Long) {
        if (end > boundary) {
            flush()
            decoded?.through(end, sealing.payloadBudget)
            receipts?.advance(end)
            boundary = end
        }
        budget.boundary()
    }

    fun through(end: Long) {
        while (runs.isNotEmpty() && runs.first().firstEnd <= end) {
            val run = runs.removeFirst()
            val source = run.observations.iterator()
            if (source.hasNext()) recoveries.add(Cursor(source, source.next(), run).also { it.baseline = baselines.remove(run.start to run.firstEnd) })
        }
        while (true) {
            val point = minOf(recoveries.peek()?.next?.through ?: Long.MAX_VALUE, displaced.firstOrNull()?.through ?: Long.MAX_VALUE)
            if (point > end || (recoveries.isEmpty() && displaced.isEmpty())) break
            enter(point)
            while (recoveries.peek()?.next?.through == point) {
                val cursor = recoveries.remove()
                val before = cursor.baseline ?: Baseline(HashMap(sealing.failedOpenings), formed.snapshot(), sealing.innerDecoded).also { cursor.baseline = it }
                val observation = cursor.next
                val opener = observation.opener.offset.toLong()
                if (cursor.run.lastEnd > observation.through && cursor.changes?.opener != opener) {
                    cursor.changes = RecoveryChanges(data, opener, observation.opener.nextOffset, cursor.run.lastEnd, lastFrameType(registry) >= SEALED_FRAME)
                }
                val changes = cursor.changes?.takeIf { it.opener == opener }
                if (changes == null || changes.due(observation.through, limits.itemsPerRead - observation.count)) project(observation, before)
                if (cursor.remaining.hasNext()) {
                    cursor.next = cursor.remaining.next()
                    recoveries.add(cursor)
                }
            }
            while (displaced.firstOrNull()?.through == point) verify(displaced.removeFirst())
        }
        enter(end)
    }

    private fun verify(segment: WireSegment, frame: WireFrame, subject: ByteString, save: (List<SignatureOutcome>) -> Unit = {}) {
        val records = readSignatures(data, segment, frame, capacity.storedBytesPerFrame, registry).orEmpty()
        if (records.isEmpty()) return
        val offset = segment.items[frame.position].offset
        val opener = checkNotNull(segment.opener.identifier)
        verify(ForwardSignature(boundary, offset, opener, subject, records), save)
    }

    private fun verify(check: ForwardSignature, save: (List<SignatureOutcome>) -> Unit = {}) {
        pending.add {
            save(replayed(receipts, check.offset, SignedSubject(check.opener, check.subject)) {
                check.records.map { verifier.verify(it, check.opener.bytes, check.subject.bytes, budget) }
            })
        }
    }

    /** Returns the already paid signature outcomes for the final coverage calculation. */
    fun readSegment(
        scan: SegmentScan, lastCommit: Int, progress: SegmentProgress,
    ): SegmentContent {
        val segment = scan.segment
        val opening = progress.opening
        val content = readForwardSegment(scan, formed, lastCommit, opening?.result ?: OpenedSegment()) { at, frame, stopped ->
            if (at < progress.frames) return@readForwardSegment
            val span = segment.items[frame.position]
            val subject = frame.link.effectiveIdentifier
            val first = frame.pendingSubject
            val end = maxOf(segment.firstVisibleAt, span.end)
            val decided = maxOf(end, frame.decidedAt)
            if (first != null && first != subject && end < decided) {
                through(end)
                verify(segment, frame, first)
            }
            through(decided)
            frame.finishPayload()
            opening?.frame(at, frame, stopped)
            if (subject != null) verify(segment, frame, subject) { progress.outcomes[frame.position] = it }
            progress.frames++
        }
        through(segment.resolvedAt)
        return content
    }

    /** A temporary fold owns its payload, formed and failed-opening state. Only the paid cryptographic work survives. */
    private fun project(recovery: PrefixRecovery, before: Baseline) {
        // Earlier decided forward frames have already charged their inner payloads at R11.
        if (recovery.allowance.chargeDecoded(before.innerDecoded) != null) return
        val wire = recoveredPrefix(data, limits, registry, recovery)
        val local = SealedRead(budget, sealing.sealing, HashMap(before.failed), wire.payloadBudget, sealing.decodedBytesPerFrame, registry)
        local.replay = receipts
        val localFormed = before.formed.snapshot()
        for ((ordinal, segment) in wire.segments.withIndex()) {
            if (segment.opener.identifier == null) continue
            val opening = SegmentOpening.create(segment, local)
            val findings = ArrayList<ContentFinding>()
            val commits = commits(segment, ordinal, checkNotNull(segment.opener.identifier).bytes, capacity.storedBytesPerFrame, findings)
            localFormed.scope = marks?.takeIf { scopeMarked(segment.opener) }?.let { FormedBudget(it.formedBytesPerRead) }
            val scan = SegmentScan(data, segment, ordinal, capacity, findings, registry)
            readForwardSegment(scan, localFormed, commits.lastCommit, opening?.result ?: OpenedSegment()) { at, frame, stopped ->
                budget.boundary()
                opening?.frame(at, frame, stopped)
                frame.link.effectiveIdentifier?.let { verify(segment, frame, it) }
            }
        }
    }
}
