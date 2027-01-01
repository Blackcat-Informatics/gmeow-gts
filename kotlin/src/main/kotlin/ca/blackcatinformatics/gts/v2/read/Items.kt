// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/** P1 item classification, offsets, and locators (sections 2.1, 2.2, 2.5 and 2.6). */

private val LOCATOR_PREFIX = byteArrayOf(0x82.toByte(), 0x03, 0x1b)
private val INDEX_PREFIX = byteArrayOf(0x8b.toByte(), 0x02, 0x0f)
private val STRUCTURAL_INDEX_PREFIX = byteArrayOf(0x8b.toByte(), 0x02, STRUCTURAL_INDEX.toByte())
private const val LOCATOR_SIZE = 11

private fun hasIndexPrefix(data: WireBytes, offset: Long, registry: ULong): Boolean =
    startsWith(data, INDEX_PREFIX, offset) || (registry >= 3uL && startsWith(data, STRUCTURAL_INDEX_PREFIX, offset))

enum class ItemKind {
    HEADER,
    RESYNC,
    FRAME,
    OFFSETS,
    LOCATOR,
    SNAPSHOT_LOCATOR,
    OPAQUE,
    ;

    val text: String get() = name.lowercase()
}

enum class ItemReason {
    WRONG_TYPE,
    NOT_DETERMINISTIC,
    WRONG_LENGTH,
    UNREGISTERED_VALUE,
    FORBIDDEN_COMBINATION,
    UNKNOWN_ITEM_KIND,
    ;

    val text: String get() = name.lowercase()
}

/** The reason of a closing finding: a wire reason or a mismatch of an index item with the segment. */
enum class ClosingReason {
    NOT_DETERMINISTIC,
    WRONG_TYPE,
    WRONG_LENGTH,
    OUT_OF_RANGE,
    UNREGISTERED_VALUE,
    FORBIDDEN_COMBINATION,
    UNORDERED_OR_REPEATED,
    INCONSISTENT_COUNTS,
    INDEX_OFFSETS,
    INDEX_LOCATOR,
    SNAPSHOT_LOCATOR,
    ;

    val text: String get() = name.lowercase()

    companion object {
        fun of(reason: WireReason): ClosingReason = valueOf(reason.name)
    }
}

/** A span of a segment: an item or a damaged region. */
sealed interface Span {
    val offset: Long
    val end: Long
}

/** One classified item. `tag` is the kind of an opaque item whose kind is the fault, its item-kind subject (P2 `subject_kind` tag 5). */
data class Item(
    val kind: ItemKind,
    override val offset: Long,
    override val end: Long,
    val reason: ItemReason? = null,
    val tag: ULong? = null,
) : Span

data class DamagedRegion(override val offset: Long, override val end: Long) : Span

data class ClosingFinding(val position: Int, val reason: ClosingReason)

private fun startsWith(data: WireBytes, prefix: ByteArray, offset: Long): Boolean {
    if (offset < 0 || offset + prefix.size > data.size) return false
    return prefix.indices.all { data[offset + it] == prefix[it] }
}

internal fun shortestHeadSize(count: ULong?): Int {
    if (count == null) return 0
    if (count < 24uL) return 1
    for (width in intArrayOf(1, 2, 4)) {
        if (count < 1uL shl (8 * width)) return 1 + width
    }
    return 9
}

/**
 * Classifies one complete item in a readable segment of a v2 file. This implements P1 section 2.2
 * in a segment of `registryVersion` with a reader of `readerRegistry`. The file reader decides the first item and the outcome of each
 * opener separately.
 */
fun classifyItem(data: WireBytes, offset: Long = 0, registryVersion: ULong = 1uL, readerRegistry: ULong = 1uL): Item =
    classifyItemAt(data, offset, itemEnd(data, offset), registryVersion, readerRegistry)

fun classifyItemAt(data: WireBytes, offset: Long, end: Long, registryVersion: ULong, readerRegistry: ULong): Item {
    val first = readHead(data, offset, offset)
    val count = first.argument
    val tagAt = first.end
    if (first.major != 4 || count == 0uL) return Item(ItemKind.OPAQUE, offset, end, ItemReason.WRONG_TYPE)
    val second = readHead(data, tagAt, offset)
    val tag = second.argument
    if (second.major != 0 || tag == null) return Item(ItemKind.OPAQUE, offset, end, ItemReason.WRONG_TYPE)
    if (tag == 1uL) return Item(ItemKind.HEADER, offset, end)
    if (tag == 5uL) return Item(ItemKind.RESYNC, offset, end)

    if (tagAt - offset != shortestHeadSize(count).toLong() || second.end - tagAt != shortestHeadSize(tag).toLong()) {
        return Item(ItemKind.OPAQUE, offset, end, ItemReason.NOT_DETERMINISTIC)
    }
    if (tag == 2uL) {
        if (count == 11uL) return Item(ItemKind.FRAME, offset, end)
        return Item(ItemKind.OPAQUE, offset, end, ItemReason.WRONG_LENGTH)
    }
    if (tag == 3uL) return Item(ItemKind.LOCATOR, offset, end)
    if (tag == 4uL) return Item(ItemKind.OFFSETS, offset, end)
    if (tag == 0uL) return Item(ItemKind.OPAQUE, offset, end, ItemReason.UNREGISTERED_VALUE)
    if (tag == SNAPSHOT_LOCATOR && readerRegistry >= 3uL && registryVersion >= 3uL) return Item(ItemKind.SNAPSHOT_LOCATOR, offset, end)
    return Item(ItemKind.OPAQUE, offset, end, unreadKind(tag, registryVersion, readerRegistry), tag)
}

/** The item kind `snapshot_locator` of registry version 3 (P1 2.6a). */
private const val SNAPSHOT_LOCATOR = 6uL

/** The reason of an opaque item of a kind, in a segment of `registryVersion` (P2-57, P2-64). */
internal fun unreadKind(tag: ULong, registryVersion: ULong, readerRegistry: ULong): ItemReason {
    val known = tag == SNAPSHOT_LOCATOR && readerRegistry >= 3uL
    return when {
        registryVersion > readerRegistry || (known && registryVersion >= 3uL) -> ItemReason.UNKNOWN_ITEM_KIND
        known -> ItemReason.FORBIDDEN_COMBINATION
        else -> ItemReason.UNREGISTERED_VALUE
    }
}

/** Writes the lengths of earlier items in one segment, opener first. */
fun encodeOffsets(itemLengths: List<ULong>): ByteArray {
    require(itemLengths.isNotEmpty() && itemLengths.all { it >= 1uL }) { "offsets require the positive lengths of earlier items" }
    return CborOut.encode(listOf(4, itemLengths))
}

/** Writes the fixed-width distance back to a segment's last index. */
fun encodeLocator(distance: ULong): ByteArray {
    require(distance >= 1uL) { "locator distance must be a positive uint" }
    return LOCATOR_PREFIX + ByteArray(8) { (distance shr (8 * (7 - it))).toByte() }
}

/** Returns an end-of-input index hint, to be confirmed by a forward walk, or null. */
fun recognizeLocator(data: WireBytes): Long? = recognizeLocator(data, DEFAULT_READER_REGISTRY)

fun recognizeLocator(data: WireBytes, registry: ULong): Long? {
    val offset = data.size - LOCATOR_SIZE
    if (offset < 0 || !startsWith(data, LOCATOR_PREFIX, offset)) return null
    var distance = 0uL
    for (index in offset + LOCATOR_PREFIX.size until data.size) distance = (distance shl 8) or data.octet(index).toULong()
    if (distance < 1uL || distance > offset.toULong()) return null
    val indexAt = offset - distance.toLong()
    if (!hasIndexPrefix(data, indexAt, registry)) return null
    val end =
        try {
            itemEnd(data, indexAt)
        } catch (_: ItemFramingError) {
            return null
        }
    return if (end <= offset) indexAt else null
}

private fun offsetLengths(data: WireBytes, offset: Long): List<ULong> {
    val decoder = Decoder(data, offset)
    decoder.record(2)
    decoder.uint(minimum = 4uL, maximum = 4uL)
    val lengths = ArrayList<ULong>()
    var remaining = decoder.array()
    while (remaining > 0uL) {
        remaining -= 1uL
        lengths.add(decoder.uint())
    }
    return lengths
}

private fun offsetsHold(data: WireBytes, items: List<Span>, position: Int): Boolean {
    var count = 0
    var holds = true
    for ((index, length) in offsetLengths(data, items[position].offset).withIndex()) {
        count = index + 1
        if (count > position || length != (items[count - 1].end - items[count - 1].offset).toULong()) holds = false
    }
    return holds && count == position
}

/** The distance of a `locator` or a `snapshot_locator`, both written in the eight-byte form (P1 2.6, 2.6a). */
private fun locatorDistance(data: WireBytes, item: Item): ULong {
    val decoder = Decoder(data, item.offset)
    decoder.record(2)
    decoder.uint()
    val offset = decoder.offset
    if (data.octet(offset) != 0x1B) {
        decoder.uint()
        throw WireError(WireReason.NOT_DETERMINISTIC, offset)
    }
    // A framed uint with this head has exactly eight argument bytes.
    var distance = 0uL
    for (index in offset + 1 until item.end) distance = (distance shl 8) or data.octet(index).toULong()
    return distance
}

/** Checks the grammar of one closing item, raising the [WireError] of its first violation. */
fun checkClosingGrammar(data: WireBytes, item: Item) {
    if (item.kind == ItemKind.OFFSETS) {
        offsetLengths(data, item.offset)
    } else if (item.kind == ItemKind.LOCATOR) {
        locatorDistance(data, item)
    }
}

/**
 * Checks closing items against one segment's observed item sequence. The sequence starts with the
 * opener and includes opaque and transparent items. Use actual item boundaries so storage claims
 * cannot move the walk. The caller supplies a readable segment after framing and recovery.
 */
fun checkClosingItems(data: WireBytes, items: List<Span>): List<ClosingFinding> =
    checkClosingItems(data, items, DEFAULT_READER_REGISTRY)

fun checkClosingItems(data: WireBytes, items: List<Span>, registry: ULong): List<ClosingFinding> =
    checkClosingItems(data, items, registry, emptyList())

/** As above, with the payload observations of `frames`, by which a capacity refusal withholds a publication check (P1 2.6a). */
internal fun checkClosingItems(data: WireBytes, items: List<Span>, registry: ULong, frames: List<WireFrame>): List<ClosingFinding> {
    var lastIndex: Long? = null
    val results = ArrayList<ClosingFinding>()
    var offsetsSeen = false
    var locatorSeen = false
    var snapshotSeen = false
    for ((position, item) in items.withIndex()) {
        val final = position == items.size - 1
        val kind = (item as? Item)?.kind
        if (kind == ItemKind.FRAME && hasIndexPrefix(data, item.offset, registry)) {
            lastIndex = item.offset
        } else if (kind == ItemKind.OFFSETS) {
            val followedOnlyByLocator = position == items.size - 2 && (items.last() as? Item)?.kind == ItemKind.LOCATOR
            val misplaced = offsetsSeen || locatorSeen || snapshotSeen || !(final || followedOnlyByLocator)
            offsetsSeen = true
            if (misplaced) {
                results.add(ClosingFinding(position, ClosingReason.UNORDERED_OR_REPEATED))
                continue
            }
            try {
                if (!offsetsHold(data, items, position)) results.add(ClosingFinding(position, ClosingReason.INDEX_OFFSETS))
            } catch (error: WireError) {
                results.add(ClosingFinding(position, ClosingReason.of(error.reason)))
            }
        } else if (kind == ItemKind.LOCATOR) {
            val misplaced = locatorSeen || snapshotSeen || !final
            locatorSeen = true
            if (misplaced) {
                results.add(ClosingFinding(position, ClosingReason.UNORDERED_OR_REPEATED))
                continue
            }
            try {
                val distance = locatorDistance(data, item)
                if (distance == 0uL || lastIndex == null || distance > item.offset.toULong() || item.offset - distance.toLong() != lastIndex) {
                    results.add(ClosingFinding(position, ClosingReason.INDEX_LOCATOR))
                }
            } catch (error: WireError) {
                results.add(ClosingFinding(position, ClosingReason.of(error.reason)))
            }
        } else if (kind == ItemKind.SNAPSHOT_LOCATOR) {
            // P1 2.6a: the fourth and last item of its segment, with no earlier closing item.
            val misplaced = position != SNAPSHOT_POSITION || !final || offsetsSeen || locatorSeen || snapshotSeen
            snapshotSeen = true
            if (misplaced) {
                results.add(ClosingFinding(position, ClosingReason.UNORDERED_OR_REPEATED))
                continue
            }
            try {
                // The refusal of a root for its depth is not settled here; one that its grammar overrules refuses nothing.
                val refused = frames.any { it.position == 1 && payloadRefused(it) && it.payload.refused?.let { deep -> snapshotFails(deep.view) } != true }
                if (!publicationHolds(data, items, locatorDistance(data, item as Item), refused)) {
                    results.add(ClosingFinding(position, ClosingReason.SNAPSHOT_LOCATOR))
                }
            } catch (error: WireError) {
                results.add(ClosingFinding(position, ClosingReason.of(error.reason)))
            }
        }
    }
    return results
}
