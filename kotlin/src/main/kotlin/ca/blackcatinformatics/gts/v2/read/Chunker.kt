// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/** The canonical GTS v2 chunker of P4 section 2. */

private const val WINDOW = 64
private const val MIN = 1 shl 14
private const val SCALE = 1 shl 16
private const val MAX = 1 shl 18
private val STRICT = 1uL shl 46
private val LOOSE = 1uL shl 50

private val GEAR: LongArray by lazy {
    val table = contextDigest("gts2 gear table", ByteArray(0), 2048)
    LongArray(256) { entry ->
        var value = 0uL
        for (byteIndex in 0 until 8) value = (value shl 8) or (table[entry * 8 + byteIndex].toULong() and 0xffuL)
        value.toLong()
    }
}

/** Yields the non-empty canonical chunks of `data` in order, each as a copy, computing each chunk when it is requested. */
fun chunks(data: ByteArray): Sequence<ByteArray> = chunks(WireBytes.of(data))

fun chunks(data: WireBytes): Sequence<ByteArray> = chunkViews(data).map { it.toByteArray() }

/** Canonical binary planning retains source slices until it emits their bounded pack. */
internal fun chunkViews(data: WireBytes): Sequence<WireBytes> =
    sequence {
        var start = 0L
        while (data.size - start > MIN) {
            val first = start + MIN - 1
            val limit = minOf(start + MAX, data.size)
            var fingerprint = 0uL
            for (pos in first - WINDOW + 1 until first) {
                fingerprint = (fingerprint shl 1) + GEAR[data.octet(pos)].toULong()
            }
            var end = limit
            for (pos in first until limit) {
                fingerprint = (fingerprint shl 1) + GEAR[data.octet(pos)].toULong()
                end = pos + 1
                if (end == limit) break
                if (fingerprint < (if (end - start < SCALE) STRICT else LOOSE)) break
            }
            yield(data.slice(start, end))
            start = end
        }
        if (start < data.size) yield(data.slice(start, data.size))
    }
