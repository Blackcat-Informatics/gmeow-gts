// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** The input `marks` of a read and the folds an honoured `hostile` mark judges (P7 2.1, P1 2.4b). */

/** The number of `uint` that `limits` holds (P7 1.1): the fields of `capacity` but the cryptographic units, items and access. */
private const val LIMITS_FIELDS = 8

/** The code of the mark `hostile` (P1 2.4b). */
private const val HOSTILE = 1uL

/**
 * The record `limits` of P7 1.1, the input `marks` of a reader that honours `hostile`: eight limits of the reader's own
 * choosing, in the order of `capacity`. The minimum capacities of P7 2 do not bind them.
 */
data class MarkLimits(
    val storedBytesPerFrame: ULong,
    val decodedBytesPerFrame: ULong,
    val labellingUnits: ULong,
    val labelledLines: ULong,
    val decodedBytesPerRead: ULong,
    val rebuiltBytesPerRead: ULong,
    val formedBytesPerRead: ULong,
    val labelledBytesPerRead: ULong,
) {
    /** The eight values in the order of `limits`. */
    fun values(): List<ULong> =
        listOf(
            storedBytesPerFrame,
            decodedBytesPerFrame,
            labellingUnits,
            labelledLines,
            decodedBytesPerRead,
            rebuiltBytesPerRead,
            formedBytesPerRead,
            labelledBytesPerRead,
        )

    companion object {
        /** Returns the limits of the eight `values` in the order of `limits`; throws [IllegalArgumentException] for another count. */
        fun of(values: List<ULong>): MarkLimits {
            require(values.size == LIMITS_FIELDS) { "marks must hold $LIMITS_FIELDS limits" }
            return MarkLimits(values[0], values[1], values[2], values[3], values[4], values[5], values[6], values[7])
        }
    }
}

/** The applicable `hostile` marks of the opener of a segment: none unless the opener is a readable resync item. */
private fun hostileMarks(opener: Opener): List<AdvisoryMark> = (opener.value as? DecodedResync)?.marks.orEmpty().filter { it.tag == HOSTILE }

/** Whether an applicable `hostile` mark of the opener targets the scope that it opens (P1 2.4b). */
fun scopeMarked(opener: Opener): Boolean = hostileMarks(opener).any { it.target == null }

/**
 * The folds that the honoured marks of a read judge (P7 2.1): the own folds of `segments` and the fold of the file. The
 * limits are those of the input `marks`.
 */
class MarkScope(val limits: MarkLimits, val segments: Set<Int>)

/** Returns the ordinals of the segments that hold a frame of `[start, end)` of the file read. */
private fun covering(wire: WireRead, start: ULong, end: ULong): List<Int> =
    wire.segments.indices.filter { ordinal ->
        wire.segments[ordinal].items.any { item ->
            item is Item && item.kind == ItemKind.FRAME && item.offset.toULong() < end && start < item.end.toULong()
        }
    }

/**
 * Returns the folds that the applicable `hostile` marks of `wire` judge under `limits`, or null when the reader honours no
 * mark (`limits` null) or no mark applies. A scope target judges the own fold of the segment it opens; a byte target
 * `[offset, offset + length)` of the file in which the item is written judges the own folds of the segments that hold a
 * frame of the range moved by `d`, the place of the item minus its `offset` (a mark of an item below its `offset` is not
 * applied). Every honoured mark judges the fold of the file.
 */
fun honouredMarks(wire: WireRead, limits: MarkLimits?): MarkScope? {
    if (limits == null) return null
    val judged = HashSet<Int>()
    var applied = false
    for ((ordinal, segment) in wire.segments.withIndex()) {
        val resync = segment.opener.value as? DecodedResync ?: continue
        val place = segment.opener.item.offset.toULong()
        for (mark in hostileMarks(segment.opener)) {
            val target = mark.target
            if (target == null) {
                applied = true
                judged.add(ordinal)
                continue
            }
            if (place < resync.offset) continue
            applied = true
            val start = target.offset + (place - resync.offset)
            val end = start + target.length
            if (start >= target.offset && end >= start) judged.addAll(covering(wire, start, end))
        }
    }
    return if (applied) MarkScope(limits, judged) else null
}
