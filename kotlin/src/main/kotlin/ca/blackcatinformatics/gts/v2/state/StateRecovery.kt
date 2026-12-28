// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.state

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.v2.read.CborOut
import ca.blackcatinformatics.gts.v2.read.ContentRead
import ca.blackcatinformatics.gts.v2.read.RangeAccumulator
import ca.blackcatinformatics.gts.v2.read.decodeHeader
import ca.blackcatinformatics.gts.v2.read.encodePlainFrame
import ca.blackcatinformatics.gts.v2.read.unitDigest
import java.math.BigInteger

/* P12 fixed-address recovery over a locked, complete file snapshot. */

private const val COMMIT_FRAME_TYPE = 14uL
private val RELEASE_TAIL_TYPES = setOf(15uL, 21uL)
private const val DECISION_FIXED = 136
private const val DIGEST_BYTES = 32
private const val GENERATION_BYTES = 8
private const val MAX_PAGE_ID = 65536

/** The segment header that every working segment carries after its immutable prefix. */
internal val HEADER: ByteArray = CborOut.encode(listOf(1, 2, 3, 1, listOf(1), listOf(1), listOf(1)))

internal val ZERO: ByteArray = ByteArray(DIGEST_BYTES)

internal fun digest(raw: ByteArray, meter: Meter): ByteArray {
    meter.debit(Resource.HASHED to raw.size.toLong(), Resource.CRYPTO to 1L)
    return unitDigest(raw)
}

private fun littleEndianBig(bytes: ByteArray): BigInteger = BigInteger(1, bytes.reversedArray())

private fun generationAt(bytes: ByteArray): ULong {
    var value = 0uL
    for (index in GENERATION_BYTES - 1 downTo 0) value = (value shl 8) or (bytes[index].toULong() and 0xffuL)
    return value
}

/** The generation, invocation and request digest of one intact decision. */
class Decision(val generation: ULong, val invocation: ByteArray, val request: ByteArray)

/** One verified decision. Never substitute a page from another selection. */
@Suppress("LongParameterList")
class State(
    val generation: ULong,
    val bank: Int,
    val invocation: ByteArray,
    val request: ByteArray,
    val selection: BigInteger,
    val identifiers: List<ByteArray>,
    val pageGenerations: List<ULong>,
    val image: ByteArray,
    /** Every intact decision, oldest first. */
    val decisions: List<Decision>,
)

private class Choice(val generation: ULong, val bank: Int, val body: ByteArray, val selection: BigInteger)

/** The admitted layout of one release: its pages, its fields and the address of every slot. */
@Suppress("LongParameterList")
class Layout(
    val prefix: ByteArray,
    val release: ByteString,
    val definition: Pin,
    val instance: ByteString,
    val schema: Pin,
    val placement: Pin,
    val revision: Int,
    val pages: List<Int>,
    val initialDigest: ByteString,
    val initial: ByteArray,
    val fields: Map<ULong, Field>,
    val objects: Set<ByteString>,
    val banks: List<List<Slot>>,
    val terminal: ByteArray,
    val key: Protection?,
    val epoch: ULong,
) {
    val size: Int get() = banks[1].last().end + terminal.size

    fun parts(image: ByteArray): List<ByteArray> {
        val parts = ArrayList<ByteArray>()
        var at = 0
        for (page in pages) {
            parts.add(image.copyOfRange(at, at + page))
            at += page
        }
        return parts
    }

    /** Starts from the admitted image and permits changes only inside field or presence masks. */
    fun checkValues(image: ByteArray) {
        admit(image.size == initial.size)
        val occupied = ByteArray(image.size)
        for (column in fields.values) {
            for (index in 0 until column.count) {
                val value = column.decode(image, index)
                if (column.kind == "object" && value != null) admit(ByteString(value as ByteArray) in objects)
                val first = column.address(index)
                occupy(occupied, first, first + column.width)
                if (column.presence != null) {
                    val bit = column.presence + index
                    occupy(occupied, bit, bit + 1)
                }
            }
        }
        admitUnusedClear(image, occupied)
    }

    fun verifyStructure(raw: ByteArray) {
        if (raw.size < size) throw IncompleteExtent("incomplete working extent")
        admit(raw.size == size && sameAt(raw, 0, prefix + HEADER))
        for (bank in banks) for (slot in bank) slot.checkShape(raw)
        admit(sameAt(raw, raw.size - terminal.size, terminal))
    }

    /** Checks both decisions first, then verifies only the selected pages. */
    fun recover(raw: ByteArray, meter: Meter): State {
        verifyStructure(raw)
        val count = pages.size
        val choices = ArrayList<Choice>()
        for (bank in 0..1) {
            val body = banks[bank].last().open(raw, key, meter)?.clear ?: continue
            val generation = generationAt(body)
            val selection =
                if (revision == 2) {
                    littleEndianBig(body.copyOfRange(DECISION_FIXED, body.size))
                } else {
                    (BigInteger.ONE.shiftLeft(count) - BigInteger.ONE) * BigInteger.valueOf(bank.toLong())
                }
            admit(selection < BigInteger.ONE.shiftLeft(count))
            if (generation == 0uL) {
                admit(body.copyOfRange(40, 104).all { it == 0.toByte() })
                admit(sameAt(body, 8, initialDigest.bytes))
                admit(revision == 1 || selection.signum() == 0)
            } else {
                admit(!sameAt(body, 40, ZERO))
            }
            choices.add(Choice(generation, bank, body, selection))
        }
        if (choices.isEmpty()) throw InvalidState("no intact decision")
        choices.sortWith(compareBy<Choice> { it.generation }.thenBy { it.bank })
        val decisions = choices.map { Decision(it.generation, it.body.copyOfRange(40, 72), it.body.copyOfRange(72, 104)) }
        if (choices.size == 2) {
            val (first, second) = choices
            if (first.generation == second.generation) {
                admit(first.generation == 0uL && first.body.copyOfRange(0, 104).contentEquals(second.body.copyOfRange(0, 104)))
                admit(revision == 1 || first.body.contentEquals(second.body))
                choices.removeLast()
            } else {
                admit(first.generation + 1uL == second.generation)
            }
        }
        val chosen = choices.last()
        val chunks = ArrayList<ByteArray>()
        val identifiers = ArrayList<ByteArray>()
        val written = ArrayList<ULong>()
        for (index in 0 until count) {
            val slot = banks[if (chosen.selection.testBit(index)) 1 else 0][index]
            val opened = slot.open(raw, key, meter) ?: throw InvalidState("selected page integrity")
            val stamp = generationAt(opened.clear)
            admit(stamp <= chosen.generation && (revision == 2 || stamp == chosen.generation))
            written.add(stamp)
            identifiers.add(opened.identifier)
            chunks.add(opened.clear.copyOfRange(GENERATION_BYTES, opened.clear.size))
        }
        val image = chunks.fold(ByteArray(0)) { all, chunk -> all + chunk }
        val tail = chosen.body.copyOfRange(DECISION_FIXED, chosen.body.size)
        admit(sameAt(chosen.body, 104, digest(identifiers.fold(tail) { all, id -> all + id }, meter)))
        admit(sameAt(chosen.body, 8, digest(image, meter)))
        if (chosen.generation == 0uL) admit(image.contentEquals(initial))
        checkValues(image)
        return State(
            chosen.generation,
            chosen.bank,
            chosen.body.copyOfRange(40, 72),
            chosen.body.copyOfRange(72, 104),
            chosen.selection,
            identifiers,
            written,
            image,
            decisions,
        )
    }
}

/** What a layout needs beyond the folded release: the resolved assets, the key and the pass's charge. */
internal class LayoutRequest(
    val maxElements: Long,
    val key: Protection?,
    val revision: Int,
    val predecessor: Pair<Pin, Pin>?,
    val assets: Map<Pin, ByteArray>,
    val debit: (String, Long) -> Unit,
)

/**
 * Builds the layout of a release that `read` folded from exactly `prefix`. A definition that does not continue the
 * admitted predecessor throws [InvalidContinuation] or [InvalidMigration]; every other contradiction throws
 * [InvalidState]. A page key that the definition does not name throws [OpaqueState].
 */
internal fun layoutFromRead(read: ContentRead, prefix: ByteArray, release: ByteString, definition: Pin, request: LayoutRequest): Layout {
    admit(request.revision == 1 || request.revision == 2)
    if (read.fold == null || read.wire.segments.size != 1) throw InvalidState("invalid release")
    val segment = read.wire.segments[0]
    admit(segment.endOffset == prefix.size.toLong() && segment.frames.isNotEmpty())
    admit(read.findings.isEmpty() && segment.framingFailure == null)
    val commit = segment.frames.firstOrNull { it.position == read.lastCommits[0] }
    if (commit == null || commit.link.effectiveIdentifier != release) throw InvalidState("release mismatch")
    admit(segment.frames.filter { it.position > commit.position }.all { it.frameType in RELEASE_TAIL_TYPES })
    val bound = request.assets
    val get = { pin: Pin -> bound[pin] ?: throw InvalidState("unbound state asset") }
    val d = fields(record(get(definition), LimitedList.PAGES), 10)
    admit(d[0] == "gts2 state" && number(d[1]) == 1uL)
    val epoch = number(d[3])
    if (epoch == 0uL && request.predecessor == null) {
        admit(d[9] == listOf(1uL))
    } else {
        checkLineage(d, request.predecessor, get)
        checkMigration(d, request.predecessor, get)
    }
    val key = request.key
    if (d[8] == listOf("clear", listOf(1uL))) {
        admit(key == null)
    } else {
        val protection = fields(d[8], 2)
        val option = fields(protection[1], 2)
        admit(protection[0] == "private" && number(option[0]) == 2uL)
        val keyId = octets(option[1])
        if (key == null || keyId != key.keyId) throw OpaqueState("opaque")
    }
    val initial = get(Pin.parse(d[6]))
    val objects = bound.keys.map { it.digest }.toSet()
    val pageList = d[7] as? List<*> ?: throw InvalidState("invalid state record")
    val table = validateImage(initial, pageList.map { it as Any }, get(Pin.parse(d[4])), get(Pin.parse(d[5])), get, objects, request.maxElements, request.debit)
    val pages = pageList.map { number(it, MAX_PAGE_ID.toULong()).toInt() }
    val opener = decodeHeader(HEADER).identifier?.bytes ?: throw InvalidState("unsupported header")
    var end = prefix.size + HEADER.size
    val decisionSize = DECISION_FIXED + if (request.revision == 2) (pages.size + 7) / 8 else 0
    val lengths = pages.map { 8 + it } + decisionSize
    val context = SlotContext(opener, release, definition, request.revision, key)
    val banks = ArrayList<List<Slot>>()
    for (bank in 0..1) {
        val slots = ArrayList<Slot>()
        for ((index, length) in lengths.withIndex()) {
            val slot = Slot.at(end, context, bank, index, length)
            slots.add(slot)
            end = slot.end
        }
        banks.add(slots)
    }
    val terminal = encodePlainFrame(opener, COMMIT_FRAME_TYPE, listOf(0, RangeAccumulator(opener).root().digest), ByteArray(0))
    return Layout(
        prefix,
        release,
        definition,
        octets(d[2]),
        Pin.parse(d[4]),
        Pin.parse(d[5]),
        request.revision,
        pages,
        Pin.parse(d[6]).digest,
        initial,
        table,
        objects,
        banks,
        terminal,
        key,
        epoch,
    )
}

/**
 * Requires the same instance and exactly the next epoch (P12-3). Checks the immediate predecessor only, without
 * recursing through migrations. Throws [InvalidContinuation] when the definition cannot continue it and
 * [UnsupportedState] when no predecessor is admitted.
 */
internal fun checkLineage(d: List<Any>, predecessor: Pair<Pin, Pin>?, get: (Pin) -> ByteArray) {
    if (predecessor == null) throw UnsupportedState("migrated state needs an admitted predecessor")
    val epoch = number(d[3])
    if (epoch == 0uL) throw InvalidContinuation("epoch zero has no predecessor")
    val (same, before) =
        try {
            val previous = fields(record(get(predecessor.first), LimitedList.PAGES), 10)
            admit(previous[0] == "gts2 state" && number(previous[1]) == 1uL)
            (octets(previous[2]) == octets(d[2])) to number(previous[3])
        } catch (failure: InvalidState) {
            throw InvalidContinuation("predecessor definition", failure)
        }
    if (!same || before + 1uL != epoch) throw InvalidContinuation("instance or epoch")
}

/** Requires the migration to bind the predecessor pins and the initial image. */
internal fun checkMigration(d: List<Any>, predecessor: Pair<Pin, Pin>?, get: (Pin) -> ByteArray) {
    if (predecessor == null) throw UnsupportedState("migrated state needs an admitted predecessor")
    val migration =
        try {
            val option = fields(d[9], 2)
            admit(number(option[0]) == 2uL)
            fields(record(get(Pin.parse(option[1]))), 3)
        } catch (failure: InvalidState) {
            throw InvalidMigration("migration record", failure)
        }
    val expected = listOf(predecessor.first.value(), predecessor.second.value(), d[6])
    if (migration != expected) throw InvalidMigration("migration pins")
}
