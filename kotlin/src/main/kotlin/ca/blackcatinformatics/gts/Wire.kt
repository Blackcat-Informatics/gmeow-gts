// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import org.bouncycastle.crypto.digests.Blake3Digest

const val SELF_DESCRIBE_TAG: Long = 55799L
const val MAGIC = "GTS1"
const val VERSION = 1

/** An octet string whose backing bytes can span several verified units. */
class ByteString private constructor(private val source: WireBytes, initial: ByteArray?) {
    constructor(bytes: ByteArray) : this(WireBytes.of(bytes), bytes)
    constructor(view: WireBytes) : this(view, null)

    private var contiguous: ByteArray? = initial
    private var currentView = source
    val view: WireBytes get() = currentView

    /** The array representation of a bounded field. It keeps the original array for array-backed values. */
    val bytes: ByteArray get() = contiguous ?: source.toByteArray().also {
        contiguous = it
        currentView = WireBytes.of(it)
    }

    fun copy(bytes: ByteArray = this.bytes): ByteString = ByteString(bytes)

    operator fun component1(): ByteArray = bytes

    override fun equals(other: Any?): Boolean =
        this === other || other is ByteString && source.size == other.source.size && view.compareTo(other.view) == 0

    override fun hashCode(): Int {
        val array = contiguous
        if (array != null) return array.contentHashCode()
        var hash = 1
        source.forEachChunk(0, source.size) { part, at, count ->
            for (i in at until at + count) hash = 31 * hash + part[i]
        }
        return hash
    }

    override fun toString(): String = "h'${hex(bytes)}'"
}

sealed interface CborValue

data class CborUInt(val value: Long) : CborValue

data class CborNInt(val value: Long) : CborValue

data class CborBytes(val value: ByteString) : CborValue

data class CborText(val value: String) : CborValue

data class CborArray(val value: List<CborValue>) : CborValue

data class CborMap(val value: List<Pair<CborValue, CborValue>>) : CborValue

data class CborTag(val tag: Long, val value: CborValue) : CborValue

data class CborBool(val value: Boolean) : CborValue

data object CborNull : CborValue

data object CborUndefined : CborValue

/**
 * A well-formed simple value or floating-point item that GTS gives no meaning: kept as received so the item
 * is delimited, never interpreted. [info] is the additional information (0 to 19, 24 to 27) and [argument]
 * the raw argument bits (the simple value for 24, the float bits for 25 to 27).
 */
data class CborSimple(val info: Int, val argument: Long) : CborValue

data class CborItem(val offset: Int, val item: CborValue)

class CborDecodeException(message: String) : RuntimeException(message)

fun bytes(data: ByteArray): CborBytes = CborBytes(ByteString(data.copyOf()))

fun text(value: String): CborText = CborText(value)

fun uint(value: Int): CborUInt = CborUInt(value.toLong())

fun uint(value: Long): CborUInt = CborUInt(value)

fun cborArray(vararg values: CborValue): CborArray = CborArray(values.toList())

fun cborMap(vararg entries: Pair<CborValue, CborValue>): CborMap = CborMap(entries.toList())

fun encode(value: CborValue): ByteArray {
    val out = ByteArrayOutputStream()
    encodeInto(out, value)
    return out.toByteArray()
}

private fun blake3WrittenBy(write: (OutputStream) -> Unit): ByteArray {
    val digest = Blake3Digest(256)
    val stream = object : OutputStream() {
        override fun write(value: Int) = digest.update(value.toByte())
        override fun write(bytes: ByteArray, offset: Int, length: Int) = digest.update(bytes, offset, length)
    }
    write(stream)
    return ByteArray(32).also { digest.doFinal(it, 0) }
}

fun blake3_256(data: ByteArray): ByteArray = blake3WrittenBy { it.write(data) }

internal fun digestStr(data: WireBytes): String = "blake3:" + hex(blake3WrittenBy { out ->
    data.forEachChunk(0, data.size, out::write)
})

fun hex(data: ByteArray): String = data.joinToString(separator = "") { "%02x".format(it.toInt() and 0xff) }

fun parseHex(text: String): ByteArray {
    val s = text.removePrefix("blake3:")
    require(s.length % 2 == 0) { "hex string must have even length" }
    return ByteArray(s.length / 2) { i ->
        s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
}

fun digestStr(data: ByteArray): String = "blake3:${hex(blake3_256(data))}"

fun normalizeDigest(digest: String): String = if (digest.startsWith("blake3:")) digest else "blake3:$digest"

fun contentId(frame: CborMap): ByteArray = hashExcluding(frame, setOf("id", "sig"))

fun headerId(header: CborMap): ByteArray = hashExcluding(header, setOf("id"))

private fun hashExcluding(map: CborMap, excluded: Set<String>): ByteArray {
    val filtered = CborMap(
        map.value.filterNot { (key, _) ->
            key is CborText && key.value in excluded
        },
    )
    return blake3WrittenBy { encodeInto(it, filtered) }
}

internal fun encodeInto(out: OutputStream, value: CborValue) {
    when (value) {
        is CborUInt -> encodeMajor(out, 0, value.value)
        is CborNInt -> encodeMajor(out, 1, -1L - value.value)
        is CborBytes -> {
            val bytes = value.value.view
            encodeMajor(out, 2, bytes.size)
            bytes.forEachChunk(0, bytes.size, out::write)
        }
        is CborText -> {
            val encoded = value.value.toByteArray(StandardCharsets.UTF_8)
            encodeMajor(out, 3, encoded.size.toLong())
            out.write(encoded)
        }
        is CborArray -> {
            encodeMajor(out, 4, value.value.size.toLong())
            value.value.forEach { encodeInto(out, it) }
        }
        is CborMap -> {
            val encoded = value.value.map { (key, entryValue) ->
                val keyBytes = encode(key)
                EncodedMapEntry(keyBytes, entryValue)
            }.sortedWith { a, b -> compareCborKeys(a.key, b.key) }
            encodeMajor(out, 5, encoded.size.toLong())
            encoded.forEach {
                out.write(it.key)
                encodeInto(out, it.value)
            }
        }
        is CborTag -> {
            encodeMajor(out, 6, value.tag)
            encodeInto(out, value.value)
        }
        is CborBool -> out.write(if (value.value) 0xf5 else 0xf4)
        CborNull -> out.write(0xf6)
        CborUndefined -> out.write(0xf7)
        is CborSimple -> {
            out.write((7 shl 5) or value.info)
            val width =
                when (value.info) {
                    24 -> 1
                    25 -> 2
                    26 -> 4
                    27 -> 8
                    else -> 0
                }
            for (i in width - 1 downTo 0) out.write(((value.argument ushr (8 * i)) and 0xff).toInt())
        }
    }
}

private data class EncodedMapEntry(val key: ByteArray, val value: CborValue)

private fun compareCborKeys(a: ByteArray, b: ByteArray): Int {
    val minLen = minOf(a.size, b.size)
    for (i in 0 until minLen) {
        val diff = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
        if (diff != 0) return diff
    }
    return a.size - b.size
}

private fun encodeMajor(out: OutputStream, major: Int, value: Long) {
    require(value >= 0) { "negative CBOR length" }
    encodeUnsignedHead(out, major, value.toULong())
}

internal fun encodeUnsignedHead(out: OutputStream, major: Int, value: ULong) {
    val prefix = major shl 5
    when {
        value <= 23uL -> out.write(prefix or value.toInt())
        value <= 0xffuL -> {
            out.write(prefix or 24)
            out.write(value.toInt())
        }
        value <= 0xffffuL -> {
            out.write(prefix or 25)
            out.write((value shr 8).toInt())
            out.write(value.toInt())
        }
        value <= 0xffffffffuL -> {
            out.write(prefix or 26)
            for (shift in 24 downTo 0 step 8) out.write((value shr shift).toInt())
        }
        else -> {
            out.write(prefix or 27)
            for (shift in 56 downTo 0 step 8) out.write((value shr shift).toInt())
        }
    }
}

fun iterItems(data: ByteArray): Pair<List<CborItem>, Int> {
    val out = mutableListOf<CborItem>()
    val torn = visitItems(WireBytes.of(data), copyBytes = true) { offset, item ->
        out += CborItem(offset.toInt(), item)
        true
    }
    return out to torn.toInt()
}

/** Delimits items at logical byte offsets. Returning false from the visitor ends the walk. */
internal fun visitItems(data: WireBytes, copyBytes: Boolean, visit: (Long, CborValue) -> Boolean): Long {
    var offset = 0L
    while (offset < data.size) {
        val length: Long
        val item = try {
            length = cborItemLength(data, offset)
            CborDecoder(data, offset, offset + length, copyBytes).decode()
        } catch (_: CborDecodeException) {
            return offset
        }
        if (!visit(offset, item)) break
        offset += length
    }
    return -1L
}

fun decode(data: ByteArray): CborValue = decode(WireBytes.of(data), copyBytes = true)

internal fun decode(data: WireBytes, copyBytes: Boolean = false): CborValue {
    val decoder = CborDecoder(data, 0L, data.size, copyBytes)
    val value = decoder.decode()
    if (decoder.position != data.size.toLong()) throw CborDecodeException("trailing CBOR bytes")
    return value
}

private class CborDecoder(
    private val data: WireBytes,
    start: Long,
    private val end: Long,
    private val copyBytes: Boolean,
) {
    var position: Long = start
        private set

    fun decode(): CborValue {
        if (position >= end) throw CborDecodeException("unexpected EOF")
        val initial = readByte()
        val major = initial ushr 5
        val info = initial and 0x1f
        return when (major) {
            0 -> CborUInt(readArgument(info))
            1 -> CborNInt(-1L - readArgument(info))
            2 -> {
                val bytes = readDefiniteBytes(info)
                CborBytes(if (copyBytes) ByteString(bytes.toByteArray()) else ByteString(bytes))
            }
            3 -> CborText(readDefiniteBytes(info).toByteArray().toString(StandardCharsets.UTF_8))
            4 -> {
                val n = readArgument(info).toIntExact()
                CborArray((0 until n).map { decode() })
            }
            5 -> {
                val n = readArgument(info).toIntExact()
                CborMap((0 until n).map { decode() to decode() })
            }
            6 -> CborTag(readArgument(info), decode())
            7 -> decodeSimple(info)
            else -> throw CborDecodeException("unsupported CBOR major type $major")
        }
    }

    private fun decodeSimple(info: Int): CborValue =
        when (info) {
            20 -> CborBool(false)
            21 -> CborBool(true)
            22 -> CborNull
            23 -> CborUndefined
            in 0..19 -> CborSimple(info, info.toLong())
            24 -> {
                val simple = readArgument(info)
                if (simple < 32) throw CborDecodeException("simple value $simple needs the one-byte form")
                CborSimple(info, simple)
            }
            25, 26, 27 -> CborSimple(info, readArgument(info))
            else -> throw CborDecodeException("unsupported CBOR simple value $info")
        }

    private fun readDefiniteBytes(info: Int): WireBytes {
        if (info == 31) throw CborDecodeException("indefinite strings are not supported")
        val n = readArgument(info)
        if (n < 0 || n > end - position) throw CborDecodeException("unexpected EOF")
        val out = data.slice(position, position + n)
        position += n
        return out
    }

    private fun readArgument(info: Int): Long =
        when {
            info <= 23 -> info.toLong()
            info == 24 -> readByte().toLong()
            info == 25 -> (readByte().toLong() shl 8) or readByte().toLong()
            info == 26 -> {
                var n = 0L
                repeat(4) { n = (n shl 8) or readByte().toLong() }
                n
            }
            info == 27 -> {
                var n = 0L
                repeat(8) { n = (n shl 8) or readByte().toLong() }
                n
            }
            else -> throw CborDecodeException("unsupported additional info $info")
        }

    private fun readByte(): Int {
        if (position >= end) throw CborDecodeException("unexpected EOF")
        return data[position++].toInt() and 0xff
    }
}

private fun Long.toIntExact(): Int {
    if (this < 0 || this > Int.MAX_VALUE) throw CborDecodeException("CBOR length exceeds JVM int range")
    return toInt()
}

private fun cborItemLength(data: WireBytes, offset: Long): Long {
    if (offset >= data.size) throw CborDecodeException("EOF")
    val start = offset
    var pos = offset
    val stack = ArrayDeque<Long>()

    fun complete() {
        while (stack.isNotEmpty()) {
            val remaining = stack.removeLast() - 1
            if (remaining > 0) {
                stack.addLast(remaining)
                break
            }
        }
    }

    while (true) {
        if (pos >= data.size) throw CborDecodeException("unexpected EOF")
        val b = data[pos++].toInt() and 0xff
        val major = b ushr 5
        val info = b and 0x1f
        if (info == 31) throw CborDecodeException("indefinite CBOR item not supported")
        val length = readLengthForScan(data, pos, info)
        pos += length.second
        when (major) {
            0, 1, 7 -> complete()
            2, 3 -> {
                if (length.first < 0 || data.size - pos < length.first) throw CborDecodeException("unexpected EOF")
                pos += length.first
                complete()
            }
            4, 5 -> {
                val fields = if (major == 5) 2 else 1
                if (length.first < 0 || length.first > (data.size - pos) / fields) throw CborDecodeException("unexpected EOF")
                if (length.first == 0L) complete() else stack.addLast(length.first * fields)
            }
            6 -> stack.addLast(1)
            else -> throw CborDecodeException("unsupported CBOR major type $major")
        }
        if (stack.isEmpty()) return pos - start
    }
}

private fun readLengthForScan(data: WireBytes, offset: Long, info: Int): Pair<Long, Int> =
    when {
        info <= 23 -> info.toLong() to 0
        info == 24 -> {
            if (offset >= data.size) throw CborDecodeException("unexpected EOF")
            (data[offset].toInt() and 0xff).toLong() to 1
        }
        info == 25 -> {
            if (offset + 2 > data.size) throw CborDecodeException("unexpected EOF")
            (((data[offset].toInt() and 0xff) shl 8) or (data[offset + 1].toInt() and 0xff)).toLong() to 2
        }
        info == 26 -> {
            if (offset + 4 > data.size) throw CborDecodeException("unexpected EOF")
            var n = 0L
            for (i in 0 until 4) n = (n shl 8) or (data[offset + i].toLong() and 0xff)
            n to 4
        }
        info == 27 -> {
            if (offset + 8 > data.size) throw CborDecodeException("unexpected EOF")
            var n = 0L
            for (i in 0 until 8) n = (n shl 8) or (data[offset + i].toLong() and 0xff)
            n to 8
        }
        else -> throw CborDecodeException("reserved CBOR additional info $info")
    }

fun CborMap.getTextKey(key: String): CborValue? =
    value.firstOrNull { (k, _) -> k is CborText && k.value == key }?.second

fun CborValue?.asText(): String? = (this as? CborText)?.value

fun CborValue?.asBytes(): ByteArray? = (this as? CborBytes)?.value?.bytes?.copyOf()

fun CborValue?.asInt(): Int? =
    when (this) {
        is CborUInt -> if (value <= Int.MAX_VALUE) value.toInt() else null
        is CborNInt -> if (value >= Int.MIN_VALUE && value <= Int.MAX_VALUE) value.toInt() else null
        else -> null
    }

fun CborValue?.asNonNegativeInt(): Int? = (this as? CborUInt)?.value?.takeIf { it <= Int.MAX_VALUE }?.toInt()

fun unwrapHeader(item: CborValue): CborMap {
    val inner =
        when (item) {
            is CborTag -> {
                if (item.tag != SELF_DESCRIBE_TAG) throw CborDecodeException("unexpected CBOR tag ${item.tag} on header")
                item.value
            }
            else -> item
        }
    return inner as? CborMap ?: throw CborDecodeException("header item is not a CBOR map")
}
