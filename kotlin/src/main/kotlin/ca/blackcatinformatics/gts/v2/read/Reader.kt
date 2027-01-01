// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.NESTING_BOUND_REGISTRY
import ca.blackcatinformatics.gts.v2.nestingLimitFor

/** Whole-input item walk for the GTS v2 reader (P7 sections 3.1 and 3.2). */

/** Whether an opener is a header or a resync item. */
enum class OpenerKind {
    HEADER,
    RESYNC,
    ;

    val text: String get() = name.lowercase()

    val itemKind: ItemKind get() = if (this == HEADER) ItemKind.HEADER else ItemKind.RESYNC
}

/** What the first item decided: an [Opener] or a [Dispatch]. */
sealed interface Decision

/** A first-item decision that is not an opener: a framing failure or a generation dispatch. */
enum class Dispatch : Decision {
    TORN_TAIL,
    UNDELIMITABLE_INPUT,
    EMPTY_INPUT,
    FIRST_GENERATION,
    UNSUPPORTED_GENERATION,
    NOT_THIS_FORMAT,
    ITEM_COUNT,
    READ_FAILED,

    /** The first item of the input holds an item deeper than the nesting limit of the reader (P1 6.3a). */
    NESTING_DEPTH,
    ;

    val text: String get() = name.lowercase()

    companion object {
        fun of(reason: FramingReason): Dispatch = if (reason == FramingReason.TORN_TAIL) TORN_TAIL else UNDELIMITABLE_INPUT
    }
}

data class Boundary(val offset: Long, val end: Long, val failure: FramingReason? = null)

/**
 * The first item of a segment and what decoding it gave. `value` is a [DecodedHeader], a
 * [DecodedResync] or the [WireError] that stopped the decode. `framing` is the same decode by a reader of registry
 * version 1, by which alone the framing test of P1 6.7 judges the opener and the items after it.
 */
data class Opener(
    val kind: OpenerKind,
    val item: Boundary,
    val value: Any,
    val scanned: Boolean = false,
    val framing: Any = value,
) : Decision {
    /** Whether framing is lost at the opener (P1 6.7, test 2). */
    val losesFraming: Boolean get() = framing is WireError

    /** The decoded header of a readable opener, or null. */
    val header: Header? get() = headerOf(value)

    /** The opener identifier of a readable opener whose hash is known, or null. */
    val identifier: ByteString? get() = identifierOf(value)

    /** The registry version by which test 3 of P1 6.7 judges the items of the segment. */
    internal val framingRegistry: ULong? get() = headerOf(framing)?.registryVersion

    /** The predecessor of the first frame for test 3 of P1 6.7, or null when the test does not apply in the segment. */
    internal val framingIdentifier: ByteString? get() = identifierOf(framing)

    private fun headerOf(decoded: Any): Header? =
        when (decoded) {
            is DecodedHeader -> decoded.header
            is DecodedResync -> decoded.header
            else -> null
        }

    private fun identifierOf(decoded: Any): ByteString? =
        when (decoded) {
            is DecodedHeader -> decoded.identifier
            is DecodedResync -> decoded.identifier
            else -> null
        }
}

/**
 * The opening decision of an input. `firstItem` is the complete first item for a refused generation,
 * so its offset and length are retained without recomputing them from the input.
 */
data class Opening(
    val decision: Decision,
    val damagedPrefix: Boundary? = null,
    val refusal: ResyncRefusal? = null,
    val firstItem: Boundary? = null,
)

/**
 * Envelope, link and payload observations for a frame in a readable segment. `envelope` is the
 * decoded [Frame] or the [FrameError] that stopped it; `frameType` is the type as read.
 */
data class WireFrame(
    val position: Int,
    val frameType: ULong?,
    val transparent: Boolean,
    val envelope: Any,
    val link: FrameLink,
    var payload: PayloadCheck,
    val detached: Boolean = false,
    val index: Boolean = frameType == 15uL,
) {
    internal var verifyPayload: (() -> PayloadCheck)? = null

    /** The `content` field of a `sealed` frame whose envelope failed. */
    internal var failedContent: WireBytes? = null

    /** P8 7.2 step 1: the payload check of a sealed frame failed, which ends the procedure before its storage is judged. */
    internal val endsAtPayload: Boolean
        get() = (envelope as? FrameError)?.sealedStorage == true && payload.state == PayloadState.DAMAGED

    internal fun finishPayload() {
        val verify = verifyPayload ?: return
        payload = verify()
        // A reference to a payload whose depth refusal is not settled is checked again once it is.
        if (!(payload.inherited && payload.refused != null)) verifyPayload = null
    }

    /** The first subject visible without the deciding item, and when the final interpretation was established. */
    internal var pendingSubject: ByteString? = null
    internal var decidedAt: Long = 0
}

/** Items of a segment and the results of the wire-level checks. */
data class WireSegment(
    val opener: Opener,
    val endOffset: Long,
    val head: ByteString?,
    val items: List<Span>,
    val frames: List<WireFrame>,
    val closing: List<ClosingFinding>,
    val framingFailure: Boundary?,
    val resyncRefusals: List<ResyncRefusal>,
    val parityRefusals: List<ParityRefusal>,
    var parity: SegmentParity = SegmentParity(),
) {
    internal var firstVisibleAt: Long = 0
    internal var resolvedAt: Long = 0
}

/**
 * A read of the input that failed: the `offset` and the `length` of the bytes asked for (P1 6.4). The bytes before
 * `offset` are the bytes read.
 */
data class ReadFailure(val offset: Long, val length: Long) {
    init {
        require(offset >= 0 && length >= 0) { "a failed read has a non-negative offset and length" }
    }
}

/**
 * Generation dispatch and item observations for a whole byte input. `payloadBudget` is the decoded
 * total of the read: the inner payloads of sealed frames charge it too. `readFailure` is the failed read at which the
 * walk stopped, null when the walk did not meet one (P1 6.6). `depthRefusal` is the offset of the first byte of the item
 * deeper than the nesting limit in the wire framing at which the read ended (P1 6.3a, P7 3.1), null when it met none.
 */
data class WireRead(
    val opening: Opening,
    val payloadBudget: PayloadBudget,
    val segments: List<WireSegment> = emptyList(),
    val itemLimitOffset: Long? = null,
    val repairedCopy: ByteString? = null,
    val readerRegistry: ULong = DEFAULT_READER_REGISTRY,
    val readFailure: ReadFailure? = null,
    val itemsDelimited: ULong = 0uL,
    /** The offsets of the complete items read that are `suppress`, and `sealed`, frames by their bytes (P7 1.3 VISIBILITY). */
    val suppressItems: Set<Long> = emptySet(),
    val sealedItems: Set<Long> = emptySet(),
    val depthRefusal: Long? = null,
) {
    internal var forwardRecoveries: List<RecoveryRun> = emptyList()
    internal var displacedChecks: List<ForwardSignature> = emptyList()

    /**
     * Whether the walk stopped before the end of the bytes, at `items_per_read`, at a depth refusal of the wire framing or at
     * a failed read: no fold is formed (P1 6.4, P5 4.3, P7 3.1).
     */
    val stopped: Boolean get() = itemLimitOffset != null || readFailure != null || depthRefusal != null
}

/** The registry version a read implements by default (P1 2.7): the current registry. */
const val DEFAULT_READER_REGISTRY = 3uL

/**
 * The capacity limits of one read: items per read, stored and decoded bytes per frame and decoded bytes per read.
 * With `forward` the read runs the steps of the access `forward` (P7 3.7): it repairs nothing and does not resume at a
 * parity frame (R9, R1 to R3). `marks` is the input `marks` of the read: the frames of a scope that an applicable
 * `hostile` mark targets are judged against its limits after the capacity step (P7 2.1).
 */
data class WireLimits(
    val itemsPerRead: ULong,
    val storedBytesPerFrame: ULong,
    val decodedBytesPerFrame: ULong,
    val decodedBytesPerRead: ULong,
    val forward: Boolean = false,
    val marks: MarkLimits? = null,
)

/** The payload budget of the limits of an honoured `hostile` mark of the scope that `opener` opens, kept over its frames alone (P7 2.1). */
private fun scopeBudget(opener: Opener, marks: MarkLimits?): PayloadBudget? =
    if (marks != null && scopeMarked(opener)) PayloadBudget(marks.storedBytesPerFrame, marks.decodedBytesPerFrame, marks.decodedBytesPerRead) else null

/** An ordinary frame delimited so far: the lookup table of P1 3.1a, with the link state it had when it was read. */
private class OrdinaryFrame(val frame: WireFrame, val direct: Boolean, val linkState: LinkState)

private class OpenSegment(val opener: Opener, data: WireBytes, budget: PayloadBudget, marks: MarkLimits?, private val reader: ULong) {
    val scope: PayloadBudget? = scopeBudget(opener, marks)
    var head: ByteString? = null
    var predecessor: ByteString?

    /** The version of a readable opener. Without one, no item kind is judged, so the version is above every reader. */
    var registryVersion: ULong = ULong.MAX_VALUE
    val parity: ParityScanner?
    val items = ArrayList<Span>()
    val frames = ArrayList<WireFrame>()
    val ordinary = ArrayList<OrdinaryFrame>()
    val refusals = ArrayList<ResyncRefusal>()
    val parityRefusals = ArrayList<ParityRefusal>()
    var pending: Pair<WireFrame, FrameLink>? = null

    /**
     * The predecessor in the chain that a reader of registry version 1 computes. It decides framing (P1 6.7, test 3) and
     * gives nothing to the result. It is null when that reader checks no link of the segment.
     */
    var framing: ByteString? = opener.framingIdentifier
        private set

    /** Whether the healing test holds for the last item in the framing chain, so that no run covers it (P1 6.7). */
    var framingHealed = false
        private set

    init {
        items.add(Item(opener.kind.itemKind, opener.item.offset, opener.item.end))
        head = opener.identifier
        if (head != null) {
            registryVersion = checkNotNull(opener.header).registryVersion
        }
        predecessor = head
        parity = head?.let { ParityScanner(data, it.bytes, budget) }
    }

    /** Advances the framing chain over an item that stays in the segment. `link` is null for an item that is no frame. */
    fun advanceFraming(link: FrameLink?) {
        framing = link?.effectiveIdentifier ?: framing
        framingHealed = link?.state == LinkState.HEALED
    }

    private fun saveFrame(frame: WireFrame) {
        frames.add(frame)
        if (parity != null && frame.frameType == PARITY && frame.link.state != LinkState.BROKEN) {
            parity.remember(items[frame.position].offset, frame.envelope, registryVersion > reader)
        }
    }

    fun addFrame(frame: WireFrame, withoutWitness: FrameLink) {
        val effective = frame.link.effectiveIdentifier
        if (effective != null) {
            head = effective
            predecessor = head
        }
        if (frame.link.state == LinkState.HEALED) {
            pending = Pair(frame, withoutWitness)
        } else {
            saveFrame(frame)
        }
    }

    fun resume(boundary: Boundary, candidate: ParityCandidate): Boundary {
        items.add(DamagedRegion(boundary.offset, candidate.offset))
        predecessor = candidate.anchor
        framing = candidate.anchor
        framingHealed = false
        val frame = candidate.frame
        val item = Item(ItemKind.FRAME, candidate.offset, frame.nextOffset)
        val position = items.size
        items.add(item)
        saveFrame(
            WireFrame(
                position,
                PARITY,
                true,
                frame,
                FrameLink(LinkState.LINKED, frame.identifier, null),
                PayloadCheck(PayloadState.VERIFIED, null, decoded = frame.storedPayload),
            ),
        )
        return Boundary(item.offset, item.end)
    }

    fun settleWitness(kept: Boolean) {
        val held = pending ?: return
        pending = null
        var frame = held.first
        if (!kept) {
            val withoutWitness = held.second
            val original = frame
            frame = original.copy(link = withoutWitness)
            frame.verifyPayload = original.verifyPayload
            frame.failedContent = original.failedContent
            frame.pendingSubject = original.pendingSubject
            // The broken subject was already visible at the frame end unless prefix recovery excluded it.
            frame.decidedAt = if (original.pendingSubject == withoutWitness.effectiveIdentifier) 0 else original.decidedAt
            head = withoutWitness.effectiveIdentifier
            predecessor = head
        }
        saveFrame(frame)
    }

    fun finish(data: WireBytes, end: Long, failure: Boundary? = null): WireSegment {
        val closing = if (head == null) emptyList() else checkClosingItems(data, items, minOf(registryVersion, reader), frames)
        return WireSegment(
            opener,
            end,
            head,
            ArrayList(items),
            ArrayList(frames),
            closing,
            failure,
            ArrayList(refusals),
            ArrayList(parityRefusals),
        )
    }
}

/** Delimits and counts items, holding look-ahead without judging it. */
internal class PrefixRecovery(
    val through: Long, val opener: DecodedResync, val count: ULong, val allowance: PayloadBudget, val scanner: ResyncScanner,
)

/** A bounded source window. Generate each speculative cursor only when its boundary is reached. */
internal class RecoveryRun(val start: Long, val firstEnd: Long, val lastEnd: Long, val observations: Sequence<PrefixRecovery>)

/** The limits of an item walk; `forwardStored` is null for whole access and `depth` for a reader that bounds no nesting. */
private class WalkLimits(val items: ULong, val forwardStored: ULong?, val depth: Int?)

private class ItemWalk(
    private val input: WireBytes,
    private val limits: WalkLimits,
    val failed: Boolean,
    private var offset: Long = 0L,
    initialCount: ULong = 0uL,
) {
    var count = initialCount
        private set
    private val held = ArrayDeque<Boundary>()
    // By offset, since a walk that resumes at a resync item may delimit the same bytes again.
    val suppressItems = HashSet<Long>()
    val sealedItems = HashSet<Long>()
    // An undelimitable region reaches EOF, but its first bad head decides the witness.
    private var undelimitableAt = 0L

    val stoppedAt: Long?
        get() = if (count == limits.items && offset < input.size) offset else null

    private fun delimit(end: Long): Boundary? {
        val start = offset
        if (start >= end || count == limits.items) return null
        var failure: FramingReason? = null
        val nextOffset =
            try {
                itemEnd(input, start, end, limits.depth)
            } catch (error: ItemFramingError) {
                if (error.reason != FramingReason.UNDELIMITABLE_INPUT && end < input.size) return null
                if (error.reason == FramingReason.NESTING_DEPTH) {
                    // The read ends at the first byte of the refused item (P1 6.3a): nothing after it is delimited,
                    // counted or held. The boundary ends at that byte.
                    offset = input.size
                    return Boundary(start, error.examinedEnd, FramingReason.NESTING_DEPTH)
                }
                // The bytes of an incomplete last item that the failed read cut off are unread, not a torn tail (P1 P1-73).
                if (error.reason == FramingReason.TORN_TAIL && failed) return null
                failure = error.reason
                if (failure == FramingReason.UNDELIMITABLE_INPUT) undelimitableAt = error.examinedEnd
                input.size
            }

        if (failure != FramingReason.TORN_TAIL) count += 1uL
        offset = nextOffset
        return Boundary(start, nextOffset, failure)
    }

    fun peek(): Boundary? {
        if (held.isEmpty()) {
            val boundary = delimit(input.size)
            if (boundary != null) held.addLast(boundary)
        }
        return held.firstOrNull()
    }

    fun take(): Boundary? {
        val item = if (held.isNotEmpty()) held.removeFirst() else delimit(input.size)
        if (item != null) countVisible(item)
        return item
    }

    /** A complete item that begins `8b 02` has its `frame_type` by its element 1 alone (P1 2.6). */
    private fun countVisible(item: Boundary) {
        if (item.failure != null || item.end - item.offset < 3 || input.octet(item.offset) != 0x8b || input.octet(item.offset + 1) != 0x02) return
        when (input.octet(item.offset + 2).toULong()) {
            SUPPRESS_TYPE -> suppressItems.add(item.offset)
            SEALED_FRAME -> sealedItems.add(item.offset)
        }
    }

    /** Capture each accepted interpretation of a complete lost item while its primary successors are held. */
    fun prefixRecoveries(scanner: ResyncScanner, budget: PayloadBudget, item: Boundary, previous: Boundary?, successors: Boolean): RecoveryRun? {
        if (limits.forwardStored == null || item.failure != null || !keptWhole(item)) return null
        val countAtItem = count - held.count { it.failure != FramingReason.TORN_TAIL && it.failure != FramingReason.NESTING_DEPTH }.toULong()
        if (countAtItem >= limits.items) return null
        val start = if (previous != null && keptWhole(previous)) previous.offset + 1 else item.offset
        // Candidates before the split can be decided with the lost item alone. Scan that range once.
        val split = maxOf(start, item.end - RESYNC_MAX)
        val initialBudget = budget.snapshot()
        val stable = scanner.atPrefix(input.slice(0, item.end), initialBudget)
        val initial = stable.scan(start, split)
        if (initial is ResyncRefusal || initialBudget.totalRefused) return null
        if (initial == null && !scanner.mayStart(split, item.end)) return null
        val limit = item.end + minOf(input.size - item.end, RESYNC_MAX.toLong())
        val firstSuccessor = if (successors) peek() else null
        val lastEnd = if (firstSuccessor != null && firstSuccessor.failure == null && fitsKeptPrefix(firstSuccessor.end - item.end)) {
            maxOf(limit, firstSuccessor.end)
        } else if (successors) limit else item.end
        val observations = sequence {
            var seen = countAtItem
            var end = item.end
            while (seen < limits.items) {
                val allowance = initialBudget.snapshot()
                val scan = stable.atPrefix(input.slice(0, end), allowance)
                val opener = initial as? DecodedResync ?: scan.scan(split, item.end) as? DecodedResync
                if (opener != null) yield(PrefixRecovery(end, opener, seen + 1uL, allowance, scan))
                if (!successors || end >= limit || end >= input.size) break
                // The first successor can straddle the look-ahead. Later ones must be complete within it.
                val next = try {
                    itemEnd(input, end, if (end == item.end) input.size else limit)
                } catch (_: ItemFramingError) {
                    break
                }
                if (!fitsKeptPrefix(next - item.end)) break
                end = next
                seen += 1uL
            }
        }
        return RecoveryRun(start, item.end, lastEnd, observations)
    }

    /**
     * Tests the failed item's run after reaching its decision point. Under forward access a complete or torn
     * item must be kept whole for replay. The scanner searches an undelimitable region as its bytes arrive.
     */
    fun recover(scanner: ResyncScanner, failed: Boundary, previous: Boundary? = null, parity: ParityScanner? = null): RecoveryResult? {
        var witnessEnd = failed.end
        if (failed.failure == null) {
            val after = peek()
            witnessEnd = when (after?.failure) {
                FramingReason.UNDELIMITABLE_INPUT -> undelimitableAt
                else -> after?.end ?: input.size
            }
            if (after != null) {
                // The next boundary can extend beyond the resync look-ahead.
                val lookahead = failed.end + minOf(input.size - failed.end, RESYNC_MAX.toLong())
                while (true) {
                    val boundary = delimit(lookahead) ?: break
                    held.addLast(boundary)
                }
            }
        }
        if (count == limits.items || !fitsKeptPrefix(witnessEnd - failed.end)) return null
        if (failed.failure != FramingReason.UNDELIMITABLE_INPUT && !keptWhole(failed)) return null
        val start = if (previous != null && keptWhole(previous)) previous.offset + 1 else failed.offset

        // Resumption at parity adds a damaged region if the walk saw an incomplete item.
        val slots = if (failed.failure == FramingReason.TORN_TAIL) 2 else 1
        val result: RecoveryResult? =
            if (failed.failure != null && parity != null && limits.items - count >= slots.toULong()) {
                parity.scan(scanner, start, failed.offset, failed.end)
            } else {
                scanner.scan(start, failed.end)
            }
        if (result is DecodedResync) {
            // P1-102: the failing item that holds or follows the accepted resync item is no item of the file.
            suppressItems.remove(failed.offset)
            sealedItems.remove(failed.offset)
            resume(result.nextOffset, 1)
        } else if (result is ParityCandidate) {
            resume(result.frame.nextOffset, slots)
        }
        return result
    }

    /** Compare the full item with stored_bytes_per_frame + resync_max without overflowing either wire integer. */
    private fun keptWhole(item: Boundary): Boolean = fitsKeptPrefix(item.end - item.offset)

    private fun fitsKeptPrefix(length: Long): Boolean {
        val stored = limits.forwardStored ?: return true
        return length <= RESYNC_MAX || (length - RESYNC_MAX).toULong() <= stored
    }

    private fun resume(end: Long, slots: Int) {
        count += slots.toULong()
        held.clear()
        offset = end
    }
}

private const val SUPPRESS_TYPE = 7uL

private fun walkedOpener(data: WireBytes, item: Boundary, kind: OpenerKind, readerRegistry: ULong): Opener {
    fun decode(reader: ULong): Any =
        try {
            if (kind == OpenerKind.HEADER) decodeHeader(data, item.offset, reader) else decodeResync(data, item.offset, reader)
        } catch (error: WireError) {
            error
        }
    val value = decode(readerRegistry)
    // An opener that this reader reads gives a reader of version 1 the same header and identifier.
    return Opener(kind, item, value, framing = if (value is WireError && readerRegistry > 1uL) decode(1uL) else value)
}

private fun scannedOpener(recovered: DecodedResync): Opener =
    Opener(OpenerKind.RESYNC, Boundary(recovered.offset.toLong(), recovered.nextOffset), recovered, scanned = true)

private fun damageBefore(data: WireBytes, start: Long, end: Long): Boundary? {
    if (start < end) {
        try {
            itemEnd(data, start, end)
        } catch (error: ItemFramingError) {
            return Boundary(start, end, error.reason)
        }
    }
    return null
}

// The first-item findings whose subject is the whole first item (P2 codes 2, 8 and 9).
private val RETAINED_FIRST_ITEM_DECISIONS = setOf(Dispatch.NOT_THIS_FORMAT, Dispatch.TORN_TAIL, Dispatch.UNDELIMITABLE_INPUT)

private fun WireWalk.openInput(firstAndSecond: Boolean): Opening {
    if (data.size == 0L) return Opening(if (walk.failed) Dispatch.READ_FAILED else Dispatch.EMPTY_INPUT)
    val first = walk.take() ?: return Opening(if (walk.stoppedAt == null) Dispatch.READ_FAILED else Dispatch.ITEM_COUNT)

    if (first.failure == FramingReason.NESTING_DEPTH) return Opening(Dispatch.NESTING_DEPTH, firstItem = first)

    val decision: Decision
    val failure = first.failure
    if (failure != null) {
        decision = Dispatch.of(failure)
    } else {
        val generation = generationField(data)
        if (generation == null) {
            decision = Dispatch.NOT_THIS_FORMAT
        } else if (generation.grammar == GenerationGrammar.FIRST_GENERATION) {
            if (generation.value == 1uL && firstAndSecond) return Opening(Dispatch.FIRST_GENERATION)
            return Opening(Dispatch.UNSUPPORTED_GENERATION, firstItem = first)
        } else if (generation.value < 2uL) {
            decision = Dispatch.NOT_THIS_FORMAT
        } else if (generation.value > 2uL) {
            return Opening(Dispatch.UNSUPPORTED_GENERATION, firstItem = first)
        } else {
            val kindAt = readHead(data, 0, 0).end
            val kind = readHead(data, kindAt, 0).argument
            val opener = walkedOpener(data, first, if (kind == 5uL) OpenerKind.RESYNC else OpenerKind.HEADER, readerRegistry)
            decision = opener
            if (!opener.losesFraming) return Opening(opener)
        }
    }

    val projected = if (observe) walk.prefixRecoveries(scanner, budget, first, null, true) else null
    val recovered = walk.recover(scanner, first)
    if (projected != null) projections.add(projected)
    if (recovered !is DecodedResync) {
        return Opening(
            decision,
            refusal = recovered as? ResyncRefusal,
            firstItem = if (decision in RETAINED_FIRST_ITEM_DECISIONS) first else null,
        )
    }

    openingAt = projected?.observations?.firstOrNull { it.opener.offset == recovered.offset }?.through ?: first.end
    return Opening(scannedOpener(recovered), damageBefore(data, 0, recovered.offset.toLong()))
}

/** Reads the envelope, link and payload of a frame item of the current segment. */
private class FrameReader(val data: WireBytes, val walk: ItemWalk, val budget: PayloadBudget, val readerRegistry: ULong) {
    private val known = lastFrameType(readerRegistry)

    /**
     * The link of a frame in the framing chain of the segment. `read` is the link that this reader gave it, null in a
     * segment whose opener it cannot read. A reader of version 1 types every content record that this reader types.
     */
    fun framingLink(segment: OpenSegment, offset: Long, read: FrameLink?): FrameLink {
        val predecessor = checkNotNull(segment.framing)
        if (read != null && read.state != LinkState.BROKEN && predecessor == segment.predecessor) return read
        val fields = checkNotNull(inspectLinkItem(data, offset, LAST_FRAME_TYPE_V1).first)
        return witnessed(fields, predecessor.bytes, checkFrameLink(fields, predecessor.bytes), LAST_FRAME_TYPE_V1)
    }

    /** Test 3 of P1 6.7 for a frame, as a reader of version 1 judges it, whatever rule of its own this reader applies. */
    fun failsFraming(frame: WireFrame?, link: FrameLink, offset: Long, registry: ULong): Boolean {
        if (link.state == LinkState.BROKEN) return true
        if (frame != null && frame.envelope !is FrameError) return false
        return try {
            decodeFrameAt(data, offset, registry, 1uL, partRules = false)
            false
        } catch (_: FrameError) {
            true
        }
    }

    /** The link of a frame after its healing test (P1 5.2), whose one witness is the item directly after it. */
    private fun witnessed(fields: FrameLinkFields, predecessor: ByteArray, link: FrameLink, known: ULong): FrameLink {
        if (link.state != LinkState.BROKEN || fields.transparent || fields.storedIdentifier == null || link.computedIdentifier == null) return link
        val following = walk.peek()
        if (following == null || following.failure != null || !matchesAt(data, FRAME_PREFIX, following.offset)) return link
        return checkFrameLink(fields, predecessor, checkNotNull(inspectLinkItem(data, following.offset, known).first))
    }

    fun read(segment: OpenSegment, offset: Long, predecessor: ByteArray): Pair<WireFrame, FrameLink> {
        val starts = frameFieldOffsets(data, offset)
        val fields = checkNotNull(inspectLinkItem(data, offset, known).first)
        val withoutWitness = checkFrameLink(fields, predecessor)
        val link = witnessed(fields, predecessor, withoutWitness, known)

        val newer = segment.registryVersion > readerRegistry
        val detached = !fields.transparent && segment.head?.bytes?.contentEquals(predecessor) != true
        val decoded =
            try {
                decodeFrameAt(data, offset, segment.registryVersion, readerRegistry)
            } catch (error: FrameError) {
                val frameType = rawFrameType(data, starts)
                // P1 3.2: any recognized storage form but `stored_plain` leaves the payload of an index of types 25 and 26 damaged.
                val plainIndex = (frameType == STRING_INDEX_FRAME || frameType == SOURCE_INDEX_FRAME) && known >= frameType
                // P1-40b: a segment below version 3 and an ineligible type look no target up.
                val referring = frameType?.takeIf { segment.registryVersion >= 3uL && referenceEligible(it) }
                val lookup = referring?.let { type -> { target: ULong -> referenceTarget(segment, target, type) } }
                val rules = StorageRules(known >= STRING_INDEX_FRAME, plainIndex, holdsSealed(frameType), lookup)
                val check = budget.prepareInvalidEnvelope(data, starts, newer, segment.scope, rules)
                val frame = WireFrame(segment.items.size, frameType, fields.transparent, error, link, unchecked, detached,
                    isIndex(frameType, minOf(readerRegistry, segment.registryVersion)))
                // An item that is not an array of eleven has no field offsets to trust.
                if (frameType == SEALED_FRAME && data.octet(offset) == 0x8b) frame.failedContent = data.slice(starts[3], starts[4])
                return Pair(checked(frame, check).also { remember(segment, it, false) }, withoutWitness)
            }
        val storage = decoded.storage
        val target = if (storage is ReferenceStorage) referenceTarget(segment, storage.target, decoded.frameType) else null
        val frame = WireFrame(segment.items.size, decoded.frameType, fields.transparent, decoded, link, unchecked, detached,
            isIndex(decoded.frameType, minOf(readerRegistry, segment.registryVersion)))
        val check = budget.prepare(decoded, segment.scope, target, holdsSealed(decoded.frameType))
        return Pair(checked(frame, check).also { remember(segment, it, storage !is ReferenceStorage) }, withoutWitness)
    }

    /** Whether the frame is `sealed` to this reader: a version 1 reader does not hold the type (P1 3.3). */
    private fun holdsSealed(type: ULong?): Boolean = type == SEALED_FRAME && known >= SEALED_FRAME

    /** Records an ordinary frame as a target that a later `stored_reference` of the segment may name (P1-40c). */
    private fun remember(segment: OpenSegment, frame: WireFrame, direct: Boolean) {
        if (!frame.transparent && frame.link.effectiveIdentifier != null) segment.ordinary.add(OrdinaryFrame(frame, direct, frame.link.state))
    }

    /**
     * Looks up the target of a `stored_reference` among the ordinary frames delimited before the referring frame
     * (P1-40c). The target must be a direct frame of the same type whose link holds or is healed.
     */
    private fun referenceTarget(segment: OpenSegment, target: ULong, frameType: ULong): () -> ReferenceTarget {
        val delimited = segment.ordinary.size
        return {
            if (target >= delimited.toULong()) {
                ReferenceTarget.Damaged
            } else {
                val entry = segment.ordinary[target.toInt()]
                if (entry.frame.frameType != frameType || !entry.direct || entry.linkState == LinkState.BROKEN) {
                    ReferenceTarget.Damaged
                } else {
                    entry.frame.finishPayload()
                    val payload = entry.frame.payload
                    when {
                        payload.state == PayloadState.UNCHECKED -> ReferenceTarget.Unchecked(payload)
                        payload.state == PayloadState.DAMAGED || payload.decoded == null -> ReferenceTarget.Damaged
                        else -> ReferenceTarget.Verified(checkNotNull(payload.decoded))
                    }
                }
            }
        }
    }

    private val unchecked = PayloadCheck(PayloadState.UNCHECKED, null)

    private fun checked(frame: WireFrame, verify: () -> PayloadCheck): WireFrame {
        frame.verifyPayload = verify
        if (budget.forwardTrace == null) frame.finishPayload()
        return frame
    }
}

private val FRAME_PREFIX = byteArrayOf(0x8b.toByte(), 0x02)

/**
 * Walks GTS v2 bytes and checks openers, links, payloads and closing claims. A legacy dispatch is
 * returned to the caller for the first-generation reader. With the default `firstAndSecond = true`,
 * input whose first item is a first-generation record (`{"v": 1}`) opens as `FIRST_GENERATION`, the
 * decision that hands the bytes to the legacy reader; readers keep reading older generations. With
 * `firstAndSecond = false` the same input opens as `UNSUPPORTED_GENERATION`, refused as a format
 * generation the caller does not read. Later or unknown generations are `UNSUPPORTED_GENERATION`
 * either way. The wire observations are inputs to parity recovery, content folding and construction
 * of the typed read result. `readerRegistry` is the registry version the reader implements (P1 2.7): a header
 * above it is case (b). `failure` is the failed read that follows `data`, whose `offset` is the length of `data`
 * (P1 6.4): the walk delimits no item from the bytes it cut off, reports no torn tail for them and does not repair
 * (P1-73). A walk that the item limit stops first meets no failed read (P1 6.6).
 */
fun readWire(
    data: WireBytes,
    limits: WireLimits,
    firstAndSecond: Boolean = true,
    readerRegistry: ULong = DEFAULT_READER_REGISTRY,
    failure: ReadFailure? = null,
): WireRead {
    return WireWalk(data, limits, readerRegistry, failure).read(firstAndSecond)
}

/** The wire walk retains additional logical observations only for a caller that can perform cryptographic work. */
internal fun forwardWire(data: WireBytes, limits: WireLimits, options: ReadInputs, decoded: ForwardDecoded? = null): WireRead =
    WireWalk(data, limits, options.registryVersion.toULong(), options.readFailure, observe = true).also { it.budget.forwardTrace = decoded }.read(options.readers == FIRST_AND_SECOND)

/** Re-enter at the accepted resync in the original coordinate space and spend only its residual allowances. */
internal fun recoveredPrefix(data: WireBytes, limits: WireLimits, reader: ULong, p: PrefixRecovery): WireRead =
    WireWalk(data.slice(0, p.through), limits, reader, null, p).read(false)

private class WireWalk(
    val data: WireBytes,
    val limits: WireLimits,
    val readerRegistry: ULong,
    val failure: ReadFailure?,
    val projection: PrefixRecovery? = null,
    val observe: Boolean = false,
) {
    init {
        require(failure == null || failure.offset == data.size) { "a failed read starts where the bytes read end: ${failure?.offset} is not ${data.size}" }
    }

    val budget = projection?.allowance ?: PayloadBudget(limits.storedBytesPerFrame, limits.decodedBytesPerFrame, limits.decodedBytesPerRead, readerRegistry >= NESTING_BOUND_REGISTRY)
    val forward = limits.forward
    val marks = limits.marks
    val walkLimits = WalkLimits(limits.itemsPerRead, if (forward) limits.storedBytesPerFrame else null, nestingLimitFor(readerRegistry))
    val walk = ItemWalk(data, walkLimits, failure != null, projection?.opener?.nextOffset ?: 0, projection?.count ?: 0uL)
    val scanner = projection?.scanner ?: ResyncScanner(data, budget)
    var openingAt = 0L
    val projections = ArrayList<RecoveryRun>()
    val displaced = ArrayList<ForwardSignature>()

    fun attachObservations(result: WireRead) {
        result.forwardRecoveries = projections
        result.displacedChecks = displaced
    }
}

private fun WireWalk.remember(segment: OpenSegment, frame: WireFrame, offset: Long, through: Long, subject: ByteString?) {
    if (subject == null) return
    val opener = segment.opener.identifier ?: return
    val records = signaturesAt(data, offset, frame, limits.storedBytesPerFrame, segment.registryVersion > readerRegistry).orEmpty()
    if (records.isNotEmpty()) displaced.add(ForwardSignature(through, offset, opener, subject, records))
}

private fun WireWalk.read(firstAndSecond: Boolean): WireRead {
    val opening = projection?.let { Opening(scannedOpener(it.opener)) } ?: openInput(firstAndSecond)
    val firstVisibleAt = projection?.through ?: openingAt
    val first = opening.decision as? Opener
        ?: return WireRead(
            opening,
            budget,
            itemLimitOffset = if (opening.decision == Dispatch.ITEM_COUNT) 0 else null,
            readerRegistry = readerRegistry,
            readFailure = failure.takeIf { opening.decision != Dispatch.ITEM_COUNT && opening.decision != Dispatch.NESTING_DEPTH },
            itemsDelimited = walk.count,
            suppressItems = walk.suppressItems,
            sealedItems = walk.sealedItems,
            depthRefusal = opening.firstItem?.end?.takeIf { opening.decision == Dispatch.NESTING_DEPTH },
        ).also(::attachObservations)

    val segments = ArrayList<WireSegment>()
    val repairs = ArrayList<ParityPatch>()

    var visible = firstVisibleAt
    fun recordSegment(complete: WireSegment, resolvedAt: Long = complete.endOffset) {
        val (parity, patches) = if (budget.forwardTrace == null) checkParity(data, complete, budget, forward, readerRegistry)
            else futureParity(complete, readerRegistry) to emptyList()
        segments.add(complete.copy(parity = parity).also { it.firstVisibleAt = visible; it.resolvedAt = resolvedAt })
        repairs.addAll(patches)
    }

    // A frame type above the reader's own registry is `unregistered_value`; one the reader holds but the header's version lacks is forbidden.
    val frameReader = FrameReader(data, walk, budget, readerRegistry)
    var segment = OpenSegment(first, data, budget, marks, readerRegistry)
    if (opening.refusal != null) segment.refusals.add(opening.refusal)
    var previous = segment.opener.item
    var completed = true
    var depthRefusal: Long? = null
    while (true) {
        val boundary = walk.take() ?: break
        budget.forwardTrace?.advanceTo(maxOf(visible, boundary.end))
        if (boundary.failure == FramingReason.NESTING_DEPTH) {
            // P1 6.3a stop rule: no scan and no later item; a pending frame has no witness (P7 3.1).
            segment.settleWitness(kept = false)
            recordSegment(segment.finish(data, previous.end))
            depthRefusal = boundary.end
            completed = false
            break
        }
        var item: Item? = null
        var opener: Opener? = null
        var frame: WireFrame? = null
        var withoutWitness: FrameLink? = null
        var framingLink: FrameLink? = null
        var failed = boundary.failure != null
        if (!failed) {
            val classified = classifyItemAt(data, boundary.offset, boundary.end, segment.registryVersion, readerRegistry)
            item = classified
            val kind = classified.kind
            if (kind == ItemKind.HEADER || kind == ItemKind.RESYNC) {
                val walked = walkedOpener(data, boundary, if (kind == ItemKind.HEADER) OpenerKind.HEADER else OpenerKind.RESYNC, readerRegistry)
                opener = walked
                failed = walked.losesFraming
            } else if (kind == ItemKind.OPAQUE) {
                // An unregistered kind fails the framing in a segment of version 1 only (P1-100).
                failed = classified.reason != ItemReason.UNKNOWN_ITEM_KIND && (classified.tag == null || segment.registryVersion <= 1uL)
            } else if (kind == ItemKind.FRAME) {
                segment.predecessor?.let { predecessor ->
                    val read = frameReader.read(segment, classified.offset, predecessor.bytes)
                    frame = read.first
                    withoutWitness = read.second
                }
                if (segment.framing != null) {
                    val link = frameReader.framingLink(segment, classified.offset, frame?.link)
                    framingLink = link
                    failed = frameReader.failsFraming(frame, link, classified.offset, checkNotNull(segment.opener.framingRegistry))
                }
            } else if (segment.framing != null) {
                try {
                    checkClosingGrammar(data, classified)
                } catch (_: WireError) {
                    failed = true
                }
            }
        }

        val before = if (segment.framingHealed) null else previous
        val healing = framingLink?.state == LinkState.HEALED
        val projected = if (observe && (failed || healing)) {
            walk.prefixRecoveries(scanner, budget, boundary, before, failed)
        } else null
        val lower = visible
        val observations = projected?.observations?.filter { it.through >= lower }.orEmpty()
        if (projected != null) projections.add(RecoveryRun(projected.start, maxOf(projected.firstEnd, lower), projected.lastEnd, observations))
        if (observe && healing && frame != null) {
            frame.decidedAt = checkNotNull(walk.peek()).end
            if (observations.none { it.through == boundary.end }) frame.pendingSubject = withoutWitness?.effectiveIdentifier
        }
        if (failed) {
            val recovered = walk.recover(scanner, boundary, before, if (forward) null else segment.parity)
            if (observations.any() && frame != null && recovered !is DecodedResync) {
                frame.decidedAt = maxOf(frame.decidedAt, walk.peek()?.end ?: boundary.end)
            }
            if (recovered is DecodedResync) {
                if (observe && boundary.failure == null) {
                    // A prefix can include the failing item or its healed predecessor before a later scan removes it.
                    val pending = segment.pending?.first
                    if (observations.none { it.through == boundary.end }) {
                        if (pending != null) remember(segment, pending, previous.offset, boundary.end, pending.link.effectiveIdentifier)
                        if (frame != null) remember(segment, frame, boundary.offset, boundary.end, withoutWitness?.effectiveIdentifier)
                    }
                    if (frame != null && healing && observations.none { it.through == frame.decidedAt }) {
                        remember(segment, frame, boundary.offset, frame.decidedAt, frame.link.effectiveIdentifier)
                    }
                }
                segment.settleWitness(kept = false)
                val failure = damageBefore(data, boundary.offset, recovered.offset.toLong())
                var end = recovered.offset.toLong()
                if (failure != null) {
                    if (failure.failure == FramingReason.UNDELIMITABLE_INPUT) {
                        segment.items.add(DamagedRegion(failure.offset, failure.end))
                    } else {
                        end = failure.offset
                    }
                }
                recordSegment(segment.finish(data, end, failure), maxOf(visible, boundary.end))
                visible = maxOf(firstVisibleAt, observations.firstOrNull { it.opener.offset == recovered.offset }?.through ?: boundary.end)
                segment = OpenSegment(scannedOpener(recovered), data, budget, marks, readerRegistry)
                previous = segment.opener.item
                continue
            }
            if (recovered is ResyncRefusal) {
                segment.refusals.add(recovered)
            } else if (recovered is ParityRefusal) {
                segment.parityRefusals.add(recovered)
            } else if (recovered is ParityCandidate) {
                segment.settleWitness(kept = false)
                previous = segment.resume(boundary, recovered)
                continue
            }
        }

        segment.settleWitness(kept = true)
        if (boundary.failure != null) {
            recordSegment(segment.finish(data, boundary.offset, boundary), maxOf(visible, boundary.end))
            completed = false
            break
        }
        if (opener != null) {
            recordSegment(segment.finish(data, boundary.offset))
            segment = OpenSegment(opener, data, budget, marks, readerRegistry)
        } else if (item != null) {
            segment.items.add(item)
            segment.advanceFraming(framingLink)
            if (frame != null) segment.addFrame(frame, checkNotNull(withoutWitness))
        }
        previous = boundary
    }
    if (completed) {
        segment.settleWitness(kept = true)
        recordSegment(segment.finish(data, previous.end))
    }
    var repaired: ByteString? = null
    if (repairs.isNotEmpty() && failure == null) {
        repaired = ByteString(data.patched(repairs.map { it.offset to it.data }))
    }
    val failed = failure.takeIf { walk.stoppedAt == null && depthRefusal == null }
    return WireRead(
        opening, budget, segments, walk.stoppedAt, repaired, readerRegistry, failed, walk.count,
        walk.suppressItems, walk.sealedItems, depthRefusal,
    ).also(::attachObservations)
}
