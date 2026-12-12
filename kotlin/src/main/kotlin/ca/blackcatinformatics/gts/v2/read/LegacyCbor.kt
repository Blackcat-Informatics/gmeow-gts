// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest

/*
 * The generic CBOR values used by the P9 conversion reading.
 *
 * The Python reader models a decoded value with the native `None | bool | int | bytes | str | tuple`
 * together with six dataclasses. Here every alternative is a [Value]:
 *
 *   None -> NullValue         bool -> BoolValue       int   -> IntValue (BigInteger)
 *   bytes -> BytesValue       str  -> TextValue       tuple -> ListValue
 *   FloatValue, SimpleValue, InvalidText, TaggedValue, MapValue keep their Python names.
 *
 * Equality is structural, as in Python, and is computed without recursion so that a value of any
 * depth compares, hashes and prints without exhausting the stack. Python's cross-type equality of
 * `True == 1` and `False == 0` is not preserved: a [BoolValue] never equals an [IntValue]. The
 * Python modules always test `type(x) is int` or `isinstance(x, bool)` before comparing, so the
 * difference cannot change a result. Python orders values only through their encoded bytes
 * ([compareBytes], unsigned and lexicographic, a prefix first) and never compares two values.
 */

/** A decoded first-generation CBOR value. */
sealed interface Value

/** CBOR null (Python `None`). */
data object NullValue : Value

/** CBOR true or false (Python `bool`). */
data class BoolValue(val value: Boolean) : Value {
    companion object {
        val TRUE = BoolValue(true)
        val FALSE = BoolValue(false)
    }
}

private val TWO_64: BigInteger = BigInteger.ONE.shiftLeft(64)

private fun ULong.legacyBig(): BigInteger {
    val low = BigInteger.valueOf(toLong())
    return if (toLong() >= 0) low else low.add(TWO_64)
}

/** A CBOR integer (Python `int`): major type 0 or 1, so within -2^64 .. 2^64 - 1. */
data class IntValue(val value: BigInteger) : Value {
    constructor(number: Long) : this(BigInteger.valueOf(number))

    companion object {
        /** The integer with the given unsigned 64-bit magnitude. */
        fun unsigned(number: ULong): IntValue = IntValue(number.legacyBig())
    }
}

/** A byte string (Python `bytes`); equality and hashing use the content. */
class BytesValue(val bytes: ByteArray) : Value {
    override fun equals(other: Any?): Boolean = other is BytesValue && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "h'" + bytes.joinToString("") { "%02x".format(it) } + "'"
}

/** A valid UTF-8 text string (Python `str`). */
data class TextValue(val text: String) : Value

/** A float as the 64-bit pattern of its double image (a half or single is widened bit-exactly). */
data class FloatValue(val bits: ULong) : Value

/** A simple value other than false, true and null; `number` is 0..255. */
data class SimpleValue(val number: Int) : Value

/** A text string that is not valid UTF-8, kept as its octets. */
class InvalidText(val octets: ByteArray) : Value {
    override fun equals(other: Any?): Boolean = other is InvalidText && octets.contentEquals(other.octets)

    override fun hashCode(): Int = octets.contentHashCode()

    override fun toString(): String = "InvalidText(" + BytesValue(octets) + ")"
}

/** A tagged item. */
data class TaggedValue(val number: ULong, val value: Value) : Value {
    override fun equals(other: Any?): Boolean = other is Value && valuesEqual(this, other)

    override fun hashCode(): Int = valueHash(this)

    override fun toString(): String = renderValue(this)
}

/** A map as its entries in wire order (Python `MapValue`); duplicates and unordered keys are kept. */
data class MapValue(val entries: List<Pair<Value, Value>>) : Value {
    override fun equals(other: Any?): Boolean = other is Value && valuesEqual(this, other)

    override fun hashCode(): Int = valueHash(this)

    override fun toString(): String = renderValue(this)

    companion object {
        val EMPTY = MapValue(emptyList())
    }
}

/** An array (Python `tuple`). */
data class ListValue(val items: List<Value>) : Value {
    override fun equals(other: Any?): Boolean = other is Value && valuesEqual(this, other)

    override fun hashCode(): Int = valueHash(this)

    override fun toString(): String = renderValue(this)

    companion object {
        val EMPTY = ListValue(emptyList())
    }
}

/** Structural equality of two values, without recursion. */
fun valuesEqual(left: Value, right: Value): Boolean {
    val pending = ArrayList<Value>()
    pending.add(left)
    pending.add(right)
    while (pending.isNotEmpty()) {
        val y = pending.removeAt(pending.lastIndex)
        val x = pending.removeAt(pending.lastIndex)
        if (x === y) continue
        when (x) {
            is ListValue -> {
                if (y !is ListValue || x.items.size != y.items.size) return false
                for (index in x.items.indices) {
                    pending.add(x.items[index])
                    pending.add(y.items[index])
                }
            }
            is MapValue -> {
                if (y !is MapValue || x.entries.size != y.entries.size) return false
                for (index in x.entries.indices) {
                    pending.add(x.entries[index].first)
                    pending.add(y.entries[index].first)
                    pending.add(x.entries[index].second)
                    pending.add(y.entries[index].second)
                }
            }
            is TaggedValue -> {
                if (y !is TaggedValue || x.number != y.number) return false
                pending.add(x.value)
                pending.add(y.value)
            }
            else -> if (x != y) return false
        }
    }
    return true
}

/** A hash that agrees with [valuesEqual], computed without recursion. */
fun valueHash(root: Value): Int {
    var hash = 17
    val pending = ArrayList<Value>()
    pending.add(root)
    while (pending.isNotEmpty()) {
        when (val value = pending.removeAt(pending.lastIndex)) {
            is ListValue -> {
                hash = 31 * (31 * hash + 1) + value.items.size
                pending.addAll(value.items)
            }
            is MapValue -> {
                hash = 31 * (31 * hash + 2) + value.entries.size
                for ((key, child) in value.entries) {
                    pending.add(key)
                    pending.add(child)
                }
            }
            is TaggedValue -> {
                hash = 31 * (31 * hash + 3) + value.number.hashCode()
                pending.add(value.value)
            }
            else -> hash = 31 * hash + value.hashCode()
        }
    }
    return hash
}

/** A readable form of a value, built without recursion. */
fun renderValue(root: Value): String {
    val text = StringBuilder()
    val pending = ArrayList<Any>()
    pending.add(root)
    while (pending.isNotEmpty()) {
        when (val item = pending.removeAt(pending.lastIndex)) {
            is String -> text.append(item)
            is ListValue -> {
                pending.add("]")
                for (index in item.items.indices.reversed()) {
                    pending.add(item.items[index])
                    if (index > 0) pending.add(", ")
                }
                text.append("[")
            }
            is MapValue -> {
                pending.add("}")
                for (index in item.entries.indices.reversed()) {
                    pending.add(item.entries[index].second)
                    pending.add(": ")
                    pending.add(item.entries[index].first)
                    if (index > 0) pending.add(", ")
                }
                text.append("{")
            }
            is TaggedValue -> {
                pending.add(")")
                pending.add(item.value)
                text.append("tag ").append(item.number).append("(")
            }
            is TextValue -> text.append('"').append(item.text).append('"')
            is IntValue -> text.append(item.value)
            is BoolValue -> text.append(item.value)
            is FloatValue -> text.append("float:").append(item.bits.toString(16))
            is SimpleValue -> text.append("simple(").append(item.number).append(")")
            else -> text.append(item)
        }
    }
    return text.toString()
}

/** The float encoding: `KEY` keeps the 64-bit image, `WIDE` canonicalises NaN, `SHORTEST` also narrows. */
enum class FloatForm {
    KEY,
    WIDE,
    SHORTEST,
    ;

    val text: String get() = name.lowercase()
}

/** One item read from `offset` to `end` (exclusive). */
data class LegacyItem(val offset: Int, val end: Int, val value: Value)

private const val INDEFINITE = -1L

private class LegacyGroup(val major: Int, val argument: ULong?, var left: Long) {
    val children = ArrayList<Value>()

    fun finish(): Value =
        when (major) {
            4 -> ListValue(children)
            5 -> {
                require(children.size % 2 == 0) { "batched(): incomplete batch" }
                MapValue(List(children.size / 2) { children[2 * it] to children[2 * it + 1] })
            }
            else -> TaggedValue(argument!!, children[0])
        }
}

private fun halfToDouble(bits: ULong): Double = java.lang.Float.float16ToFloat(bits.toShort()).toDouble()

/** The double image (as its 64 bits) of a half (`additional` 25) or single (26) float pattern. */
fun wideBits(additional: Int, bits: ULong): ULong {
    if (additional == 27) return bits
    val fractionWidth = if (additional == 25) 10 else 23
    val exponentWidth = if (additional == 25) 5 else 8
    val exponent = (1uL shl exponentWidth) - 1uL
    if (((bits shr fractionWidth) and exponent) == exponent) {
        val sign = bits shr (fractionWidth + exponentWidth)
        val fraction = bits and ((1uL shl fractionWidth) - 1uL)
        return (sign shl 63) or (0x7FFuL shl 52) or (fraction shl (52 - fractionWidth))
    }
    val number = if (additional == 25) halfToDouble(bits) else Float.fromBits(bits.toInt()).toDouble()
    return number.toRawBits().toULong()
}

private fun decodeUtf8(chunk: ByteArray): String? =
    try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(chunk))
            .toString()
    } catch (_: CharacterCodingException) {
        null
    }

private fun readString(data: ByteArray, start: Int, length: ULong?, text: Boolean): Pair<Value, Int> {
    var position = start
    val chunks = ArrayList<ByteArray>()
    if (length == null) {
        while (data.octet(position) != 0xFF) {
            val head = readHead(WireBytes.of(data), position.toLong(), position.toLong())
            position = Math.toIntExact(head.end)
            val size = head.argument!!.toInt()
            chunks.add(data.copyOfRange(position, position + size))
            position += size
        }
        position += 1
    } else {
        val size = length.toInt()
        chunks.add(data.copyOfRange(position, position + size))
        position += size
    }
    val joined = ByteArrayOutputStream()
    for (chunk in chunks) joined.write(chunk)
    if (!text) return BytesValue(joined.toByteArray()) to position
    val decoded = StringBuilder()
    for (chunk in chunks) {
        val piece = decodeUtf8(chunk) ?: return InvalidText(joined.toByteArray()) to position
        decoded.append(piece)
    }
    return TextValue(decoded.toString()) to position
}

private fun simple(argument: ULong, additional: Int): Value =
    if (additional >= 25) {
        FloatValue(wideBits(additional, argument))
    } else {
        when (argument) {
            20uL -> BoolValue.FALSE
            21uL -> BoolValue.TRUE
            22uL -> NullValue
            else -> SimpleValue(argument.toInt())
        }
    }

/** Reads one item without tag coercions, numeric key collisions or a depth cap. */
fun decodeLegacyItem(data: ByteArray, offset: Int = 0): LegacyItem = decodeFramedItem(data, offset, itemEnd(data, offset))

/** Reads the item from `offset` to its already known `end`. */
fun decodeFramedItem(data: ByteArray, offset: Int, end: Int): LegacyItem {
    var position = offset
    val groups = ArrayList<LegacyGroup>()
    while (position < end) {
        val additional = data.octet(position) and 31
        val head = readHead(WireBytes.of(data), position.toLong(), offset.toLong())
        val major = head.major
        val argument = head.argument
        position = Math.toIntExact(head.end)
        var value: Value
        if (major == 2 || major == 3) {
            val (string, next) = readString(data, position, argument, major == 3)
            value = string
            position = next
        } else if (major in 4..6) {
            val left =
                when {
                    major == 6 -> 1L
                    argument == null -> INDEFINITE
                    else -> argument.toLong() * (major - 3)
                }
            val group = LegacyGroup(major, argument, left)
            if (left != 0L) {
                groups.add(group)
                continue
            }
            value = group.finish()
        } else if (argument == null) {
            value = groups.removeAt(groups.lastIndex).finish()
        } else if (major == 7) {
            value = simple(argument, additional)
        } else {
            val magnitude = argument.legacyBig()
            value = IntValue(if (major == 0) magnitude else BigInteger.ONE.negate().subtract(magnitude))
        }
        var complete = true
        while (groups.isNotEmpty()) {
            val parent = groups.last()
            parent.children.add(value)
            if (parent.left == INDEFINITE) {
                complete = false
                break
            }
            parent.left -= 1
            if (parent.left != 0L) {
                complete = false
                break
            }
            value = groups.removeAt(groups.lastIndex).finish()
        }
        if (complete) return LegacyItem(offset, end, value)
    }
    throw AssertionError("complete CBOR item did not produce a value")
}

private fun writeHead(out: ByteArrayOutputStream, major: Int, number: ULong) {
    val prefix = major shl 5
    if (number < 24uL) {
        out.write(prefix or number.toInt())
        return
    }
    val (additional, width) =
        when {
            number < 256uL -> 24 to 1
            number < 65536uL -> 25 to 2
            number < 4294967296uL -> 26 to 4
            else -> 27 to 8
        }
    out.write(prefix or additional)
    for (shift in (width - 1) * 8 downTo 0 step 8) out.write((number shr shift).toInt() and 0xff)
}

/** The head bytes of a major type and number, in shortest form (Python `_encode_head`). */
fun encodeHead(major: Int, number: ULong): ByteArray {
    val out = ByteArrayOutputStream()
    writeHead(out, major, number)
    return out.toByteArray()
}

private val FLOAT_NAN = byteArrayOf(0xf9.toByte(), 0x7e, 0x00)
private val FLOAT_NEGATIVE_INFINITY = byteArrayOf(0xf9.toByte(), 0xfc.toByte(), 0x00)
private val FLOAT_POSITIVE_INFINITY = byteArrayOf(0xf9.toByte(), 0x7c, 0x00)

private fun bigEndian(bits: ULong): ByteArray = ByteArray(8) { (bits shr (56 - 8 * it)).toByte() }

private fun encodeFloat(bits: ULong, form: FloatForm): ByteArray {
    val wide = bigEndian(bits)
    if (form != FloatForm.KEY) {
        if (((bits shr 52) and 0x7FFuL) == 0x7FFuL) {
            if ((bits and ((1uL shl 52) - 1uL)) != 0uL) return FLOAT_NAN
            return if ((bits shr 63) != 0uL) FLOAT_NEGATIVE_INFINITY else FLOAT_POSITIVE_INFINITY
        }
        if (form == FloatForm.SHORTEST) {
            // A narrow pattern is used only when widening it reproduces the exact image, that is
            // when the value is representable; a value that overflows the narrow type is not.
            val single = Double.fromBits(bits.toLong()).toFloat()
            val half = java.lang.Float.floatToFloat16(single)
            if (wideBits(25, half.toUShort().toULong()) == bits) {
                return byteArrayOf(0xf9.toByte(), (half.toInt() shr 8).toByte(), half.toByte())
            }
            val raw = single.toRawBits()
            if (wideBits(26, raw.toUInt().toULong()) == bits) {
                return byteArrayOf(0xfa.toByte(), (raw shr 24).toByte(), (raw shr 16).toByte(), (raw shr 8).toByte(), raw.toByte())
            }
        }
    }
    return byteArrayOf(0xfb.toByte()) + wide
}

private fun writeBigInteger(out: ByteArrayOutputStream, major: Int, number: BigInteger) {
    if (number.bitLength() <= 64) {
        writeHead(out, major, number.toLong().toULong())
        return
    }
    out.write(0xc0 or (major + 1))
    val magnitude = number.toByteArray().let { if (it.size > 1 && it[0].toInt() == 0) it.copyOfRange(1, it.size) else it }
    writeHead(out, 2, magnitude.size.toULong())
    out.write(magnitude)
}

private fun writeScalar(out: ByteArrayOutputStream, item: Value) {
    when (item) {
        NullValue -> out.write(0xf6)
        is BoolValue -> out.write(if (item.value) 0xf5 else 0xf4)
        is IntValue ->
            if (item.value.signum() >= 0) {
                writeBigInteger(out, 0, item.value)
            } else {
                writeBigInteger(out, 1, BigInteger.ONE.negate().subtract(item.value))
            }
        is BytesValue -> {
            writeHead(out, 2, item.bytes.size.toULong())
            out.write(item.bytes)
        }
        is TextValue -> {
            val encoded = item.text.toByteArray(Charsets.UTF_8)
            writeHead(out, 3, encoded.size.toULong())
            out.write(encoded)
        }
        else -> throw IllegalArgumentException("not a scalar value: $item")
    }
}

/** Compares byte strings as Python does: unsigned, lexicographic, a proper prefix first. */
fun compareBytes(left: ByteArray, right: ByteArray): Int = java.util.Arrays.compareUnsigned(left, right)

private sealed interface PendingItem {
    val target: ByteArrayOutputStream
}

private class PendingSingle(val value: Value, override val target: ByteArrayOutputStream) : PendingItem

private class PendingRaw(val bytes: ByteArray, override val target: ByteArrayOutputStream) : PendingItem

private class PendingMapOrder(
    val entries: List<Pair<ByteArrayOutputStream, Value>>,
    override val target: ByteArrayOutputStream,
) : PendingItem

/** Encodes a source value for key comparison or one P9 identity preimage. */
fun encodeLegacyValue(value: Value, floats: FloatForm = FloatForm.KEY): ByteArray {
    val encoded = ByteArrayOutputStream()
    val pending = ArrayList<PendingItem>()
    pending.add(PendingSingle(value, encoded))
    while (pending.isNotEmpty()) {
        val next = pending.removeAt(pending.lastIndex)
        val target = next.target
        when (next) {
            is PendingRaw -> target.write(next.bytes)
            is PendingMapOrder -> {
                val ordered = next.entries.map { (buffer, child) -> buffer.toByteArray() to child }
                    .sortedWith { left, right -> compareBytes(left.first, right.first) }
                for ((key, child) in ordered.asReversed()) {
                    pending.add(PendingSingle(child, target))
                    pending.add(PendingRaw(key, target))
                }
            }
            is PendingSingle -> {
                when (val item = next.value) {
                    is ListValue -> {
                        writeHead(target, 4, item.items.size.toULong())
                        for (child in item.items.asReversed()) pending.add(PendingSingle(child, target))
                    }
                    is MapValue -> {
                        val entries = item.entries
                        writeHead(target, 5, entries.size.toULong())
                        if (entries.size == 1) {
                            pending.add(PendingSingle(entries[0].second, target))
                            pending.add(PendingSingle(entries[0].first, target))
                        } else if (entries.isNotEmpty()) {
                            val keys = entries.map { (_, child) -> ByteArrayOutputStream() to child }
                            pending.add(PendingMapOrder(keys, target))
                            for (index in entries.indices) pending.add(PendingSingle(entries[index].first, keys[index].first))
                        }
                    }
                    is TaggedValue -> {
                        writeHead(target, 6, item.number)
                        pending.add(PendingSingle(item.value, target))
                    }
                    is FloatValue -> target.write(encodeFloat(item.bits, floats))
                    is SimpleValue ->
                        if (item.number < 24) {
                            target.write(0xE0 or item.number)
                        } else {
                            target.write(0xF8)
                            target.write(item.number)
                        }
                    is InvalidText -> {
                        writeHead(target, 3, item.octets.size.toULong())
                        target.write(item.octets)
                    }
                    else -> writeScalar(target, item)
                }
            }
        }
    }
    return encoded.toByteArray()
}

/** Applies the shallow merge, comparing keys by their encoded bytes; the result is in encoded-key order. */
fun mergeLegacyMaps(maps: Iterable<MapValue>): MapValue {
    val byKey = java.util.TreeMap<ByteArray, Pair<Value, Value>>(::compareBytes)
    for (value in maps) {
        for ((key, child) in value.entries) byKey[encodeLegacyValue(key)] = key to child
    }
    return MapValue(byKey.values.toList())
}

private val ID_KEY = TextValue("id")
private val SIG_KEY = TextValue("sig")

/** Judges a source ID against both item-wide float encodings of P9. */
fun sourceIdMatches(item: MapValue, header: Boolean = false): Boolean {
    val stored = item.entries.filter { (key, _) -> key == ID_KEY }.map { it.second }
    if (stored.size != 1) return false
    val identifier = stored[0] as? BytesValue ?: return false
    val content =
        MapValue(
            item.entries.filter { (key, _) -> key != ID_KEY && (header || key != SIG_KEY) },
        )
    return listOf(FloatForm.WIDE, FloatForm.SHORTEST).any { form ->
        MessageDigest.isEqual(legacyBlake3(encodeLegacyValue(content, form)), identifier.bytes)
    }
}
