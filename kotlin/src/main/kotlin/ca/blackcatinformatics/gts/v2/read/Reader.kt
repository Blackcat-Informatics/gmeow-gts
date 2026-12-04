// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes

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
    ;

    val text: String get() = name.lowercase()

    companion object {
        fun of(reason: FramingReason): Dispatch = if (reason == FramingReason.TORN_TAIL) TORN_TAIL else UNDELIMITABLE_INPUT
    }
}

data class Boundary(val offset: Long, val end: Long, val failure: FramingReason? = null)

/**
 * The first item of a segment and what decoding it gave. `value` is a [DecodedHeader], a
 * [DecodedResync] or the [WireError] that stopped the decode.
 */
data class Opener(val kind: OpenerKind, val item: Boundary, val value: Any, val scanned: Boolean = false) : Decision {
    /** The decoded header of a readable opener, or null. */
    val header: Header?
        get() =
            when (value) {
                is DecodedHeader -> value.header
                is DecodedResync -> value.header
                else -> null
            }

    /** The opener identifier of a readable opener whose hash is known, or null. */
    val identifier: ByteString?
        get() =
            when (value) {
                is DecodedHeader -> value.identifier
                is DecodedResync -> value.identifier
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
    val payload: PayloadCheck,
    val detached: Boolean = false,
)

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
    val parity: SegmentParity = SegmentParity(),
)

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
 * walk stopped, null when the walk did not meet one (P1 6.6).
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
) {
    /** Whether the walk stopped before the end of the bytes, at `items_per_read` or at a failed read: no fold is formed (P1 6.4, P5 4.3). */
    val stopped: Boolean get() = itemLimitOffset != null || readFailure != null
}

/** The registry version a read implements by default (P1 2.7): the current registry. */
const val DEFAULT_READER_REGISTRY = 2uL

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

private class OpenSegment(val opener: Opener, data: WireBytes, budget: PayloadBudget, marks: MarkLimits?) {
    val scope: PayloadBudget? = scopeBudget(opener, marks)
    var head: ByteString? = null
    var predecessor: ByteString?
    var registryVersion: ULong = 2uL
    val parity: ParityScanner?
    val items = ArrayList<Span>()
    val frames = ArrayList<WireFrame>()
    val refusals = ArrayList<ResyncRefusal>()
    val parityRefusals = ArrayList<ParityRefusal>()
    var pending: Pair<WireFrame, FrameLink>? = null

    init {
        items.add(Item(opener.kind.itemKind, opener.item.offset, opener.item.end))
        head = opener.identifier
        if (head != null) {
            // Unknown kinds fail framing only under a readable version 1 opener.
            registryVersion = checkNotNull(opener.header).registryVersion
        }
        predecessor = head
        parity = head?.let { ParityScanner(data, it.bytes, budget) }
    }

    private fun saveFrame(frame: WireFrame) {
        frames.add(frame)
        if (parity != null && frame.frameType == PARITY && frame.link.state != LinkState.BROKEN) {
            parity.remember(items[frame.position].offset, frame.envelope, registryVersion > 1uL)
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
            frame = frame.copy(link = withoutWitness)
            head = withoutWitness.effectiveIdentifier
            predecessor = head
        }
        saveFrame(frame)
    }

    fun finish(data: WireBytes, end: Long, failure: Boundary? = null): WireSegment {
        val closing = if (head == null) emptyList() else checkClosingItems(data, items)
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
private class ItemWalk(
    private val input: WireBytes,
    private val itemLimit: ULong,
    val failed: Boolean,
    private val forwardStoredLimit: ULong?,
) {
    var count = 0uL
        private set
    private var offset = 0L
    private val held = ArrayDeque<Boundary>()
    // An undelimitable region reaches EOF, but its first bad head decides the witness.
    private var undelimitableAt = 0L

    val stoppedAt: Long?
        get() = if (count == itemLimit && offset < input.size) offset else null

    private fun delimit(end: Long): Boundary? {
        val start = offset
        if (start >= end || count == itemLimit) return null
        var failure: FramingReason? = null
        val nextOffset =
            try {
                itemEnd(input, start, end)
            } catch (error: ItemFramingError) {
                if (error.reason == FramingReason.TORN_TAIL && end < input.size) return null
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
        if (held.isNotEmpty()) return held.removeFirst()
        return delimit(input.size)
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
        if (count == itemLimit || !fitsKeptPrefix(witnessEnd - failed.end)) return null
        if (failed.failure != FramingReason.UNDELIMITABLE_INPUT && !keptWhole(failed)) return null
        val start = if (previous != null && keptWhole(previous)) previous.offset + 1 else failed.offset

        // Resumption at parity adds a damaged region if the walk saw an incomplete item.
        val slots = if (failed.failure == FramingReason.TORN_TAIL) 2 else 1
        val result: RecoveryResult? =
            if (failed.failure != null && parity != null && itemLimit - count >= slots.toULong()) {
                parity.scan(scanner, start, failed.offset, failed.end)
            } else {
                scanner.scan(start, failed.end)
            }
        if (result is DecodedResync) {
            resume(result.nextOffset, 1)
        } else if (result is ParityCandidate) {
            resume(result.frame.nextOffset, slots)
        }
        return result
    }

    /** Compare the full item with stored_bytes_per_frame + resync_max without overflowing either wire integer. */
    private fun keptWhole(item: Boundary): Boolean = fitsKeptPrefix(item.end - item.offset)

    private fun fitsKeptPrefix(length: Long): Boolean {
        val stored = forwardStoredLimit ?: return true
        return length <= RESYNC_MAX || (length - RESYNC_MAX).toULong() <= stored
    }

    private fun resume(end: Long, slots: Int) {
        count += slots.toULong()
        held.clear()
        offset = end
    }
}

private fun walkedOpener(data: WireBytes, item: Boundary, kind: OpenerKind, reader: ULong): Opener {
    val value: Any =
        try {
            if (kind == OpenerKind.HEADER) decodeHeader(data, item.offset, reader) else decodeResync(data, item.offset, reader)
        } catch (error: WireError) {
            error
        }
    return Opener(kind, item, value)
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

private fun openInput(data: WireBytes, walk: ItemWalk, scanner: ResyncScanner, firstAndSecond: Boolean, reader: ULong): Opening {
    if (data.size == 0L) return Opening(if (walk.failed) Dispatch.READ_FAILED else Dispatch.EMPTY_INPUT)
    val first = walk.take() ?: return Opening(if (walk.stoppedAt == null) Dispatch.READ_FAILED else Dispatch.ITEM_COUNT)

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
            val opener = walkedOpener(data, first, if (kind == 5uL) OpenerKind.RESYNC else OpenerKind.HEADER, reader)
            decision = opener
            if (opener.value !is WireError) return Opening(opener)
        }
    }

    val recovered = walk.recover(scanner, first)
    if (recovered !is DecodedResync) {
        return Opening(
            decision,
            refusal = recovered as? ResyncRefusal,
            firstItem = if (decision in RETAINED_FIRST_ITEM_DECISIONS) first else null,
        )
    }

    return Opening(scannedOpener(recovered), damageBefore(data, 0, recovered.offset.toLong()))
}

/** Reads the envelope, link and payload of a frame item of the current segment. */
private class FrameReader(val data: WireBytes, val walk: ItemWalk, val budget: PayloadBudget, val readerRegistry: ULong) {
    private val known = lastFrameType(readerRegistry)

    /** P1-100 judges the common envelope at registry 1 even when this reader rejects a field. */
    fun failsFraming(frame: WireFrame, offset: Long, registry: ULong): Boolean {
        if (frame.link.state == LinkState.BROKEN) return true
        if (frame.envelope !is FrameError) return false
        if (readerRegistry == 1uL || registry == 1uL) return true
        return try {
            decodeFrameAt(data, offset, registry, 1uL)
            false
        } catch (_: FrameError) {
            true
        }
    }

    fun read(segment: OpenSegment, offset: Long, predecessor: ByteArray): Pair<WireFrame, FrameLink> {
        val starts = frameFieldOffsets(data, offset)
        val fields = checkNotNull(inspectLinkItem(data, offset, known).first)
        val withoutWitness = checkFrameLink(fields, predecessor)
        var link = withoutWitness
        if (link.state == LinkState.BROKEN && !fields.transparent && fields.storedIdentifier != null && link.computedIdentifier != null) {
            val following = walk.peek()
            if (following != null && following.failure == null && matchesAt(data, FRAME_PREFIX, following.offset)) {
                val witness = checkNotNull(inspectLinkItem(data, following.offset, known).first)
                link = checkFrameLink(fields, predecessor, witness)
            }
        }

        val newer = segment.registryVersion > readerRegistry
        val detached = !fields.transparent && segment.head?.bytes?.contentEquals(predecessor) != true
        val decoded =
            try {
                decodeFrameAt(data, offset, segment.registryVersion, readerRegistry)
            } catch (error: FrameError) {
                val payload = budget.checkInvalidEnvelope(data, starts, newer, segment.scope)
                val frameType =
                    try {
                        Decoder(data, starts[0], ::FrameError).uint()
                    } catch (_: FrameError) {
                        null
                    }
                return Pair(WireFrame(segment.items.size, frameType, fields.transparent, error, link, payload, detached), withoutWitness)
            }
        val payload = budget.check(decoded, segment.scope)
        return Pair(WireFrame(segment.items.size, decoded.frameType, fields.transparent, decoded, link, payload, detached), withoutWitness)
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
    require(failure == null || failure.offset == data.size) { "a failed read starts where the bytes read end: ${failure?.offset} is not ${data.size}" }
    val forward = limits.forward
    val marks = limits.marks
    val budget = PayloadBudget(limits.storedBytesPerFrame, limits.decodedBytesPerFrame, limits.decodedBytesPerRead)
    val walk = ItemWalk(data, limits.itemsPerRead, failure != null, if (forward) limits.storedBytesPerFrame else null)
    val scanner = ResyncScanner(data, budget)
    val opening = openInput(data, walk, scanner, firstAndSecond, readerRegistry)
    val first = opening.decision as? Opener
        ?: return WireRead(
            opening,
            budget,
            itemLimitOffset = if (opening.decision == Dispatch.ITEM_COUNT) 0 else null,
            readerRegistry = readerRegistry,
            readFailure = failure.takeIf { opening.decision != Dispatch.ITEM_COUNT },
            itemsDelimited = walk.count,
        )

    val segments = ArrayList<WireSegment>()
    val repairs = ArrayList<ParityPatch>()

    fun recordSegment(complete: WireSegment) {
        val (parity, patches) = checkParity(data, complete, budget, forward, readerRegistry)
        segments.add(complete.copy(parity = parity))
        repairs.addAll(patches)
    }

    // A frame type above the reader's own registry is `unregistered_value`; one the reader holds but the header's version lacks is forbidden.
    val frameReader = FrameReader(data, walk, budget, readerRegistry)
    var segment = OpenSegment(first, data, budget, marks)
    if (opening.refusal != null) segment.refusals.add(opening.refusal)
    var previous = segment.opener.item
    var completed = true
    while (true) {
        val boundary = walk.take() ?: break
        var item: Item? = null
        var opener: Opener? = null
        var frame: WireFrame? = null
        var withoutWitness: FrameLink? = null
        var failed = boundary.failure != null
        if (!failed) {
            val classified = classifyItemAt(data, boundary.offset, boundary.end, segment.registryVersion)
            item = classified
            val kind = classified.kind
            if (kind == ItemKind.HEADER || kind == ItemKind.RESYNC) {
                val walked = walkedOpener(data, boundary, if (kind == ItemKind.HEADER) OpenerKind.HEADER else OpenerKind.RESYNC, readerRegistry)
                opener = walked
                failed = walked.value is WireError
            } else if (kind == ItemKind.OPAQUE) {
                failed = classified.reason != ItemReason.UNKNOWN_ITEM_KIND
            } else if (segment.predecessor != null) {
                if (kind == ItemKind.FRAME) {
                    val read = frameReader.read(segment, classified.offset, checkNotNull(segment.predecessor).bytes)
                    frame = read.first
                    withoutWitness = read.second
                    failed = frameReader.failsFraming(frame, classified.offset, segment.registryVersion)
                } else {
                    try {
                        checkClosingGrammar(data, classified)
                    } catch (_: WireError) {
                        failed = true
                    }
                }
            }
        }

        if (failed) {
            val before = if (segment.pending == null) previous else null
            val recovered = walk.recover(scanner, boundary, before, if (forward) null else segment.parity)
            if (recovered is DecodedResync) {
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
                recordSegment(segment.finish(data, end, failure))
                segment = OpenSegment(scannedOpener(recovered), data, budget, marks)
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
            recordSegment(segment.finish(data, boundary.offset, boundary))
            completed = false
            break
        }
        if (opener != null) {
            recordSegment(segment.finish(data, boundary.offset))
            segment = OpenSegment(opener, data, budget, marks)
        } else if (item != null) {
            segment.items.add(item)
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
    return WireRead(opening, budget, segments, walk.stoppedAt, repaired, readerRegistry, failure.takeIf { walk.stoppedAt == null }, walk.count)
}
