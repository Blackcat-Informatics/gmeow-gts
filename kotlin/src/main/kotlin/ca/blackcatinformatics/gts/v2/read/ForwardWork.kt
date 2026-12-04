// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import java.util.PriorityQueue
import java.util.TreeMap

/** Immutable source offsets identify the nonce, ciphertext and encoded signature records throughout a read. */
internal class ForwardReceipts(storedLimit: ULong, projected: List<RecoveryRun>, displaced: List<ForwardSignature>) {
    private val results = TreeMap<Long, MutableMap<Any, Any?>>()
    // Recovery can revisit the preceding item and the lost item, then consume one resync look-ahead.
    private val window = minOf(storedLimit, (Long.MAX_VALUE / 2 - 2 * RESYNC_MAX).toULong()).toLong() * 2 + 3L * RESYNC_MAX

    private val windows = TreeMap<Long, Long>().apply {
        val spans = projected.map { it.start..it.lastEnd } + displaced.map { it.offset..it.through }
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
        if ((windows.floorEntry(offset)?.value ?: -1L) < offset) return operation()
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
    val sealing = SealedRead(setup.budget, setup.sealing, HashMap(), wire.payloadBudget, capacity.decodedBytesPerFrame, wire.readerRegistry)
    private val runs = ArrayDeque(wire.forwardRecoveries.sortedBy { it.firstEnd })
    private class Baseline(val failed: Map<ByteString, Int>, val formed: FormedBudget, val innerDecoded: ULong)
    private class Cursor(val remaining: Iterator<PrefixRecovery>, var next: PrefixRecovery, var baseline: Baseline? = null)
    private val recoveries = PriorityQueue(compareBy<Cursor> { it.next.through }.thenBy { it.next.opener.offset })
    private val displaced = ArrayDeque(wire.displacedChecks.sortedBy { it.through })
    private val pending = ArrayList<() -> Unit>()
    private var boundary = 0L
    private val budget = sealing.budget
    private val registry = wire.readerRegistry
    private val limits = WireLimits(capacity.itemsPerRead, capacity.storedBytesPerFrame, capacity.decodedBytesPerFrame, capacity.decodedBytesPerRead, true, marks)
    private val receipts = if (runs.isEmpty() && displaced.isEmpty()) null else ForwardReceipts(capacity.storedBytesPerFrame, wire.forwardRecoveries, wire.displacedChecks)

    init {
        wire.forwardRecoveries = emptyList()
        wire.displacedChecks = emptyList()
        sealing.replay = receipts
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
            receipts?.advance(end)
            boundary = end
        }
        budget.boundary()
    }

    fun through(end: Long) {
        while (runs.isNotEmpty() && runs.first().firstEnd <= end) {
            val source = runs.removeFirst().observations.iterator()
            if (source.hasNext()) recoveries.add(Cursor(source, source.next()))
        }
        while (true) {
            val point = minOf(recoveries.peek()?.next?.through ?: Long.MAX_VALUE, displaced.firstOrNull()?.through ?: Long.MAX_VALUE)
            if (point > end || (recoveries.isEmpty() && displaced.isEmpty())) break
            enter(point)
            while (recoveries.peek()?.next?.through == point) {
                val cursor = recoveries.remove()
                val before = cursor.baseline ?: Baseline(HashMap(sealing.failedOpenings), formed.snapshot(), sealing.innerDecoded).also { cursor.baseline = it }
                project(cursor.next, before)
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
        scan: SegmentScan, opening: SegmentOpening?, lastCommit: Int,
        outcomes: MutableMap<Int, List<SignatureOutcome>>,
    ): SegmentContent {
        val segment = scan.segment
        val content = readForwardSegment(scan, formed, lastCommit, opening?.result ?: OpenedSegment()) { at, frame, stopped ->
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
            opening?.frame(at, frame, stopped)
            if (subject != null) verify(segment, frame, subject) { outcomes[frame.position] = it }
        }
        through(segment.endOffset)
        return content
    }

    /** A temporary fold owns its payload, formed and failed-opening state. Only the paid cryptographic work survives. */
    private fun project(recovery: PrefixRecovery, before: Baseline) {
        // A candidate whose charge no longer fits after previous inner payloads is absent from the prefix.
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
