// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.state

import ca.blackcatinformatics.gts.ByteString
import java.math.BigInteger

/* P12 fixed-width state images: the field table, its values and every unused bit. */

private const val MAX_PAGES = 4096
private const val MAX_FIELDS = 4096
private const val MAX_PAGE_BYTES = 65536
private const val MAX_BYTES_WIDTH = 65536L * 8
private const val OBJECT_WIDTH = 256L
private const val GEOMETRY_BOUND = 1L shl 31

private val NUMERIC_KINDS = setOf("int", "uint", "enum")

/** One column of the image: its geometry, its value range and its presence bits. */
@Suppress("LongParameterList")
class Field(
    val kind: String,
    val count: Long,
    val start: Long,
    val width: Long,
    val stride: Long,
    val presence: Long?,
    private val low: BigInteger = BigInteger.ZERO,
    private val high: BigInteger = BigInteger.ZERO,
    private val codes: Set<BigInteger> = emptySet(),
) {
    fun address(index: Long): Long {
        admit(index in 0 until count)
        return start + index * stride
    }

    /** Decodes element `index`: a [ByteArray] for bytes and objects, a [BigInteger] for numbers, null when absent. */
    fun decode(image: ByteArray, index: Long): Any? {
        val first = address(index)
        val shift = (first % 8).toInt()
        val raw = image.copyOfRange((first / 8).toInt(), ((first + width + 7) / 8).toInt())
        val value: Any = if (kind == "bytes" || kind == "object") raw else numeric(raw, shift)
        if (presence != null) {
            val bit = presence + index
            if (image[(bit / 8).toInt()].toInt() and (1 shl (bit % 8).toInt()) == 0) {
                admit(if (value is ByteArray) value.all { it == 0.toByte() } else value == BigInteger.ZERO)
                return null
            }
        }
        if (value is BigInteger) {
            admit(value >= low && value <= high)
            if (kind == "enum") admit(value in codes)
        }
        return value
    }

    private fun numeric(raw: ByteArray, shift: Int): BigInteger {
        var value = BigInteger(1, raw.reversedArray()).shiftRight(shift).and(BigInteger.ONE.shiftLeft(width.toInt()) - BigInteger.ONE)
        if (kind == "int" && value.testBit(width.toInt() - 1)) value -= BigInteger.ONE.shiftLeft(width.toInt())
        return value
    }
}

private fun littleEndian(value: ByteString, signed: Boolean): BigInteger {
    val big = BigInteger(1, value.bytes.reversedArray())
    return if (signed && big.testBit(63)) big - BigInteger.ONE.shiftLeft(64) else big
}

/** A position or count as a Long. A value above the bound is held at it, and lies outside every extent. */
private fun bounded(value: ULong): Long = minOf(value, GEOMETRY_BOUND.toULong()).toLong()

private fun exact(value: Any): BigInteger = BigInteger(number(value).toString())

/**
 * The last value bit of a field whose records [fieldOf] admitted, in exact arithmetic. It throws [StateOverflow] when a
 * value or presence position leaves the unsigned 64-bit range.
 */
private fun lastBit(schema: Any, location: Any): BigInteger {
    val placement = fields(location, 5)
    val steps = exact(fields(schema, 8)[4]) - BigInteger.ONE
    val last = exact(placement[1]) + steps * exact(placement[3]) + exact(placement[2]) - BigInteger.ONE
    val presence = optional(placement[4])?.let { exact(it) + steps } ?: BigInteger.ZERO
    if (maxOf(last, presence).bitLength() > 64) throw StateOverflow("state layout arithmetic")
    return last
}

/** Refuses a count above a ceiling of P12 section 1 as a capacity. */
private fun within(resource: String, count: Long, ceiling: Int) {
    if (count > ceiling) throw CapacityExceeded(resource, count)
}

private fun fieldOf(schema: Any, location: Any, asset: (Pin) -> ByteArray): Pair<ULong, Field> {
    val definition = fields(schema, 8)
    val placement = fields(location, 5)
    val key = number(definition[0])
    val count = number(definition[4])
    val start = number(placement[1])
    val width = number(placement[2])
    val stride = number(placement[3])
    val kind = definition[3]
    admit(key == number(placement[0]) && key > 0uL && count > 0uL)
    label(definition[1])
    label(definition[2])
    admit(stride >= width && width > 0uL)
    val presence = optional(placement[4])?.let { number(it) }
    val lowBytes = optional(definition[5])
    val highBytes = optional(definition[6])
    val dictionaryPin = optional(definition[7])
    val elements = bounded(count)
    val first = bounded(start)
    val bits = bounded(width)
    val step = if (elements == 1L) bits else bounded(stride)
    val presenceAt = presence?.let { bounded(it) }
    if (kind == "object" || kind == "bytes") {
        admit(lowBytes == null && highBytes == null && dictionaryPin == null)
        admit(start % 8uL == 0uL && width % 8uL == 0uL && (count == 1uL || stride % 8uL == 0uL))
        admit(if (kind == "object") bits == OBJECT_WIDTH else bits <= MAX_BYTES_WIDTH)
        return key to Field(kind as String, elements, first, bits, step, presenceAt)
    }
    admit(kind is String && kind in NUMERIC_KINDS && bits <= 64)
    val signed = kind == "int"
    val lower = littleEndian(octets(lowBytes, 8), signed)
    val upper = littleEndian(octets(highBytes, 8), signed)
    val bound = BigInteger.ONE.shiftLeft(bits.toInt() - if (signed) 1 else 0)
    admit((if (signed) bound.negate() else BigInteger.ZERO) <= lower && lower <= upper && upper < bound)
    val codes = LinkedHashSet<BigInteger>()
    if (kind == "enum") {
        val names = HashSet<String>()
        var last = BigInteger.valueOf(-1)
        for (pair in record(asset(Pin.parse(dictionaryPin)))) {
            val entry = fields(pair, 2)
            val value = BigInteger(number(entry[0]).toString())
            admit(last < value && lower <= value && value <= upper)
            admit(names.add(label(entry[1])))
            last = value
            codes.add(value)
        }
        admit(codes.isNotEmpty())
    } else {
        admit(dictionaryPin == null)
    }
    return key to Field(kind as String, elements, first, bits, step, presenceAt, lower, upper, codes)
}

/** Marks the bits `first` until `end` as used, and requires that no earlier mark covers them. */
internal fun occupy(used: ByteArray, first: Long, end: Long) {
    admit(first < end && end <= used.size.toLong() * 8)
    for (byte in (first / 8).toInt() until ((end + 7) / 8).toInt()) {
        val lo = maxOf(0L, first - byte * 8L).toInt()
        val hi = minOf(8L, end - byte * 8L).toInt()
        val mask = (1 shl hi) - (1 shl lo)
        admit(used[byte].toInt() and mask == 0)
        used[byte] = (used[byte].toInt() or mask).toByte()
    }
}

/**
 * Validates page boundaries, field values, presence and all unused bits. `debit` receives the resource name and the
 * amount of each count that a pass charges. It throws [StateOverflow] when layout arithmetic leaves the unsigned
 * 64-bit range and [CapacityExceeded] when a count exceeds a ceiling or the element capacity.
 */
@Suppress("LongParameterList")
internal fun validateImage(
    image: ByteArray,
    pages: List<Any>,
    schema: ByteArray,
    layout: ByteArray,
    asset: (Pin) -> ByteArray,
    objects: Set<ByteString>,
    maxElements: Long,
    debit: (String, Long) -> Unit,
): Map<ULong, Field> {
    admit(pages.isNotEmpty())
    within("pages", pages.size.toLong(), MAX_PAGES)
    val sizes =
        pages.map {
            val size = number(it)
            admit(size > 0uL)
            within("page_bytes", minOf(size, Long.MAX_VALUE.toULong()).toLong(), MAX_PAGE_BYTES)
            size.toLong()
        }
    admit(image.size.toLong() == sizes.sum())
    val limits = ArrayList<Long>()
    var total = 0L
    for (size in sizes) {
        total += size
        limits.add(8 * total)
    }
    val definitions = record(schema)
    val locations = record(layout)
    within("fields", maxOf(definitions.size, locations.size).toLong(), MAX_FIELDS)
    admit(definitions.isNotEmpty() && definitions.size == locations.size)
    debit("fields", definitions.size.toLong())
    val used = ByteArray(image.size)
    val result = LinkedHashMap<ULong, Field>()
    var last = 0uL
    var remaining = maxElements
    for (index in definitions.indices) {
        val (key, field) = fieldOf(definitions[index], locations[index], asset)
        admit(key > last)
        last = key
        result[key] = field
        admit(lastBit(definitions[index], locations[index]) < BigInteger.valueOf(limits.last()))
        debit("field_elements", field.count)
        remaining -= field.count
        if (remaining < 0) throw CapacityExceeded(null, 0)
        if (field.presence != null) occupy(used, field.presence, field.presence + field.count)
        for (element in 0 until field.count) {
            val first = field.address(element)
            val end = first + field.width
            admit(end <= limits.first { it > first })
            occupy(used, first, end)
            val value = field.decode(image, element)
            if (value != null && field.kind == "object") admit(ByteString(value as ByteArray) in objects)
        }
    }
    admitUnusedClear(image, used)
    return result
}

/** Requires every bit of `image` that `used` does not mark to be zero. */
internal fun admitUnusedClear(image: ByteArray, used: ByteArray) {
    admit(image.size == used.size)
    admit(image.indices.all { image[it].toInt() and used[it].toInt().inv() == 0 })
}
