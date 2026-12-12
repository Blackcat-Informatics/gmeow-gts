// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import com.github.luben.zstd.ZstdException
import com.github.luben.zstd.ZstdInputStream
import org.bouncycastle.crypto.digests.Blake3Digest
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.zip.CRC32
import java.util.zip.DataFormatException
import java.util.zip.Inflater

/*
 * The first-generation library pieces that the P9 source reading uses: the transform catalog of
 * the Python module `gts.codec` (the baseline codecs, bounded reversal), the first-generation index
 * root of `gts.mmr` and the BLAKE3-256 digest. Only what `conversion_source` calls is ported.
 */

/** BLAKE3-256 of `data` (Python `blake3_256`). */
fun legacyBlake3(data: ByteArray): ByteArray {
    val digest = Blake3Digest(256)
    digest.update(data, 0, data.size)
    val out = ByteArray(32)
    digest.doFinal(out, 0)
    return out
}

private const val LEAF_DOMAIN = "gts-mmr-leaf-v1"
private const val PARENT_DOMAIN = "gts-mmr-parent-v1"
private const val ROOT_DOMAIN = "gts-mmr-root-v1"

private class MmrPeak(val height: Int, val hash: ByteArray)

/** Computes the first-generation index root for an ordered frame prefix (Python `root_for_ids`). */
fun legacyIndexRoot(frameIds: Iterable<ByteArray>): ByteArray {
    val peaks = ArrayList<MmrPeak>()
    var count = 0
    for (identifier in frameIds) {
        count += 1
        var peak = MmrPeak(0, legacyBlake3(CborOut.encode(listOf(LEAF_DOMAIN, count - 1, identifier))))
        while (peaks.isNotEmpty() && peaks.last().height == peak.height) {
            val left = peaks.removeAt(peaks.lastIndex)
            val height = peak.height + 1
            peak = MmrPeak(height, legacyBlake3(CborOut.encode(listOf(PARENT_DOMAIN, height, left.hash, peak.hash))))
        }
        peaks.add(peak)
    }
    val peakValues = peaks.map { listOf(it.height, it.hash) }
    return legacyBlake3(CborOut.encode(listOf(ROOT_DOMAIN, count, peakValues)))
}

/** The class of a catalog codec. */
enum class LegacyCodecClass {
    ENCODE,
    COMPRESS,
    ENCRYPT,
    ;

    val text: String get() = name.lowercase()
}

/** A transform catalog entry; `dictionary` is the zstd dictionary it names, if any. */
data class LegacyCodec(val name: String, val cls: LegacyCodecClass, val dictionary: ByteArray? = null) {
    override fun equals(other: Any?): Boolean =
        other is LegacyCodec &&
            name == other.name &&
            cls == other.cls &&
            (dictionary?.contentEquals(other.dictionary) ?: (other.dictionary == null))

    override fun hashCode(): Int = (name.hashCode() * 31 + cls.hashCode()) * 31 + (dictionary?.contentHashCode() ?: 0)
}

/** A transform that cannot be reversed; `reason` is `unknown-codec` or `missing-key`. */
class CodecUnavailableError(val reason: String, detail: String) : RuntimeException(detail)

/** A codec library cannot reverse a payload: it is damaged, truncated or beyond this reader's limits. */
class PayloadDecodeError(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/** A reverse transform exceeded the output budget. */
class PayloadLimitError(message: String) : RuntimeException(message)

private const val CHUNK = 131072
private const val BUFFER_SIZE = 8192
private const val ZSTD_DEFAULT_WINDOW_LOG = 27
private const val ZSTD_WINDOW_LOG_MAX = 31
private const val ZSTD_MAX_BLOCK = 128 * 1024
private const val ZSTD_MAGIC = 0xFD2FB528L
private const val ZSTD_SKIPPABLE_FIRST = 0x184D2A50L
private const val ZSTD_SKIPPABLE_LAST = 0x184D2A5FL
private val ZSTD_DICT_ID_BYTES = intArrayOf(0, 1, 2, 4)
private val ZSTD_CONTENT_SIZE_BYTES = intArrayOf(0, 2, 4, 8)

private fun limitError(): PayloadLimitError = PayloadLimitError("decoded payload exceeds its byte budget")

/** Reads until `read` returns nothing, requesting the room left under `limit` plus one byte. */
private fun readOutput(limit: ULong?, read: (Int) -> ByteArray): ByteArray {
    val out = ByteArrayOutputStream()
    while (true) {
        val size =
            if (limit == null) {
                CHUNK
            } else {
                val room = limit - out.size().toULong()
                if (room >= CHUNK.toULong()) CHUNK else (room + 1uL).toInt()
            }
        val chunk = read(size)
        if (chunk.isEmpty()) return out.toByteArray()
        if (limit != null && out.size().toULong() + chunk.size.toULong() > limit) throw limitError()
        out.write(chunk)
    }
}

/**
 * The raw reader of Python's `gzip` module over an in-memory file: members are read in turn, each
 * header and trailer is checked, and zero padding between members is skipped.
 */
private class GzipReader(private val data: ByteArray) {
    private var position = 0
    private var inflater = Inflater(true)
    private var finished = false
    private var newMember = true
    private val crc = CRC32()
    private var streamSize = 0L

    private fun truncated(): Nothing = throw PayloadDecodeError("Compressed file ended before the end-of-stream marker was reached")

    private fun readExact(count: Int): ByteArray {
        if (data.size - position < count) truncated()
        val chunk = data.copyOfRange(position, position + count)
        position += count
        return chunk
    }

    private fun skipTerminated() {
        while (position < data.size) {
            val octet = data[position]
            position += 1
            if (octet.toInt() == 0) break
        }
    }

    private fun readHeader(): Boolean {
        if (position == data.size) return false
        val magic = data.copyOfRange(position, minOf(position + 2, data.size))
        position += magic.size
        if (magic.size != 2 || magic[0] != 0x1f.toByte() || magic[1] != 0x8b.toByte()) throw PayloadDecodeError("Not a gzipped file")
        val fixed = readExact(8)
        if (fixed[0].toInt() != 8) throw PayloadDecodeError("Unknown compression method")
        val flag = fixed[1].toInt()
        if (flag and 4 != 0) {
            val extra = readExact(2)
            readExact((extra[0].toInt() and 0xff) or ((extra[1].toInt() and 0xff) shl 8))
        }
        if (flag and 8 != 0) skipTerminated()
        if (flag and 16 != 0) skipTerminated()
        if (flag and 2 != 0) readExact(2)
        return true
    }

    private fun readTrailer() {
        val trailer = readExact(8)
        var storedCrc = 0L
        var storedSize = 0L
        for (index in 3 downTo 0) {
            storedCrc = (storedCrc shl 8) or (trailer[index].toLong() and 0xff)
            storedSize = (storedSize shl 8) or (trailer[index + 4].toLong() and 0xff)
        }
        if (storedCrc != crc.value) throw PayloadDecodeError("CRC check failed")
        if (storedSize != (streamSize and 0xffffffffL)) throw PayloadDecodeError("Incorrect length of data produced")
        while (position < data.size && data[position].toInt() == 0) position += 1
    }

    /** Returns up to `size` bytes, or nothing at the end of the file. */
    fun read(size: Int): ByteArray {
        while (true) {
            if (finished) {
                readTrailer()
                newMember = true
                inflater.end()
                inflater = Inflater(true)
                finished = false
            }
            if (newMember) {
                crc.reset()
                streamSize = 0L
                if (!readHeader()) return ByteArray(0)
                newMember = false
                inflater.setInput(data, position, data.size - position)
            }
            val out = ByteArray(size)
            val produced =
                try {
                    inflater.inflate(out)
                } catch (error: DataFormatException) {
                    throw PayloadDecodeError("invalid deflate data: ${error.message}", error)
                }
            if (inflater.finished()) {
                finished = true
                position = data.size - inflater.remaining
            }
            if (produced > 0) {
                crc.update(out, 0, produced)
                streamSize += produced
                return out.copyOf(produced)
            }
            if (!finished && (inflater.needsInput() || inflater.needsDictionary())) truncated()
        }
    }
}

/** Python's `io.BufferedReader` over the raw gzip reader, which decides how far the decoder runs ahead. */
private class BufferedGzip(private val raw: GzipReader) {
    private val buffer = ByteArray(BUFFER_SIZE)
    private var position = 0
    private var end = 0

    fun read(size: Int): ByteArray {
        val buffered = end - position
        if (size <= buffered) {
            val chunk = buffer.copyOfRange(position, position + size)
            position += size
            return chunk
        }
        val out = ByteArray(size)
        var remaining = size
        var written = 0
        if (buffered > 0) {
            System.arraycopy(buffer, position, out, 0, buffered)
            remaining -= buffered
            written += buffered
        }
        position = 0
        end = 0
        while (remaining > 0) {
            val request = remaining - remaining % BUFFER_SIZE
            if (request == 0) break
            val chunk = raw.read(request)
            if (chunk.isEmpty()) return out.copyOf(written)
            System.arraycopy(chunk, 0, out, written, chunk.size)
            remaining -= chunk.size
            written += chunk.size
        }
        position = 0
        end = 0
        while (remaining > 0 && end < BUFFER_SIZE) {
            val chunk = raw.read(BUFFER_SIZE - end)
            if (chunk.isEmpty()) return out.copyOf(written)
            System.arraycopy(chunk, 0, buffer, end, chunk.size)
            end += chunk.size
            val taken = minOf(remaining, chunk.size)
            System.arraycopy(buffer, position, out, written, taken)
            written += taken
            position += taken
            remaining -= taken
        }
        return out
    }
}

private fun littleEndian(data: ByteArray, start: Int, width: Int): ULong {
    var value = 0uL
    for (index in width - 1 downTo 0) value = (value shl 8) or (data[start + index].toULong() and 0xffuL)
    return value
}

private fun zstdWindow(descriptor: Int): ULong {
    val base = 1uL shl (10 + (descriptor shr 3))
    return base + (base shr 3) * (descriptor and 7).toULong()
}

private fun zstdError(message: String): Nothing = throw PayloadDecodeError(message)

/** The window limit of the bounded decoder as a power of two. */
private fun zstdWindowLog(dictionary: ByteArray?, outputLimit: ULong?): Int {
    if (outputLimit == null) return ZSTD_DEFAULT_WINDOW_LOG
    // One complete block may be expanded before the caller can observe the next output byte.
    if (outputLimit > (1uL shl 40)) return ZSTD_WINDOW_LOG_MAX
    val needed = outputLimit + ZSTD_MAX_BLOCK.toULong() + (dictionary?.size ?: 0).toULong() + 1uL
    return minOf(64 - (needed - 1uL).countLeadingZeroBits(), ZSTD_WINDOW_LOG_MAX)
}

private class ZstdEdit(val start: Int, val end: Int, val replacement: ByteArray)

/**
 * Walks every frame and block header of `data` without decoding and refuses a payload that is not
 * whole zstd frames. Under an output limit a frame that declares a window above the bounded window
 * is rewritten to declare the bounded window, which changes neither its content nor its checksum.
 * Returns the (possibly rewritten) bytes and the window log to decode with.
 */
private fun prepareZstdFrames(data: ByteArray, dictionary: ByteArray?, outputLimit: ULong?): Pair<ByteArray, Int> {
    val windowLog = zstdWindowLog(dictionary, outputLimit)
    val windowLimit = 1uL shl windowLog
    val edits = ArrayList<ZstdEdit>()
    val size = data.size
    var position = 0
    while (position < size) {
        if (size - position < 4) zstdError("zstd frame is truncated")
        val magic = littleEndian(data, position, 4).toLong()
        if (magic in ZSTD_SKIPPABLE_FIRST..ZSTD_SKIPPABLE_LAST) {
            if (size - position < 8) zstdError("zstd skippable frame is truncated")
            val next = position.toLong() + 8 + littleEndian(data, position + 4, 4).toLong()
            if (next > size) zstdError("zstd skippable frame is truncated")
            position = next.toInt()
            continue
        }
        if (magic != ZSTD_MAGIC) zstdError("payload is not a zstd frame (unknown magic number)")
        position += 4
        if (position >= size) zstdError("zstd frame is truncated")
        val flagsPosition = position
        val flags = data.octet(position)
        position += 1
        val singleSegment = flags and 0x20 != 0
        if (flags and 0x08 != 0) zstdError("zstd frame header sets a reserved bit")
        var windowByte = 0
        if (!singleSegment) {
            if (position >= size) zstdError("zstd frame is truncated")
            windowByte = data.octet(position)
            position += 1
        }
        val dictionaryBytes = ZSTD_DICT_ID_BYTES[flags and 3]
        if (position + dictionaryBytes > size) zstdError("zstd frame is truncated")
        if (dictionary == null && (position until position + dictionaryBytes).any { data[it].toInt() != 0 }) {
            zstdError("zstd frame names a dictionary that the reader does not hold")
        }
        position += dictionaryBytes
        val sizeBytes = ZSTD_CONTENT_SIZE_BYTES[flags shr 6].takeIf { it != 0 } ?: if (singleSegment) 1 else 0
        if (position + sizeBytes > size) zstdError("zstd frame is truncated")
        var window = zstdWindow(windowByte)
        if (singleSegment) {
            window = littleEndian(data, position, sizeBytes)
            if (flags shr 6 == 1) window += 256uL
        }
        position += sizeBytes
        if (window > windowLimit) {
            if (outputLimit == null) zstdError("zstd frame declares a window above the reader's limit")
            // The bounded decode cannot reach a backreference outside this prefix.
            edits.add(
                ZstdEdit(
                    flagsPosition,
                    flagsPosition + if (singleSegment) 1 else 2,
                    byteArrayOf((flags and 0x20.inv()).toByte(), ((windowLog - 10) shl 3).toByte()),
                ),
            )
        }
        while (true) {
            if (position + 3 > size) zstdError("zstd frame is truncated")
            val header = littleEndian(data, position, 3).toInt()
            val blockType = (header shr 1) and 3
            val blockSize = header shr 3
            if (blockType == 3 || blockSize > ZSTD_MAX_BLOCK) zstdError("zstd block header is invalid")
            position += 3 + if (blockType == 1) 1 else blockSize
            if (position > size) zstdError("zstd frame is truncated")
            if (header and 1 != 0) break
        }
        if (flags and 0x04 != 0) {
            position += 4
            if (position > size) zstdError("zstd frame is truncated")
        }
    }
    if (edits.isEmpty()) return data to windowLog
    val out = ByteArrayOutputStream()
    var cursor = 0
    for (edit in edits) {
        out.write(data, cursor, edit.start - cursor)
        out.write(edit.replacement)
        cursor = edit.end
    }
    out.write(data, cursor, size - cursor)
    return out.toByteArray() to windowLog
}

private fun decodeZstd(data: ByteArray, dictionary: ByteArray?, limit: ULong?): ByteArray {
    val (prepared, windowLog) = prepareZstdFrames(data, dictionary, limit)
    if (prepared.isEmpty()) return ByteArray(0)
    try {
        ZstdInputStream(ByteArrayInputStream(prepared)).use { stream ->
            stream.setLongMax(windowLog)
            if (dictionary != null) stream.setDict(dictionary)
            return readOutput(limit) { size ->
                val chunk = ByteArray(size)
                var filled = 0
                while (filled < size) {
                    val count = stream.read(chunk, filled, size - filled)
                    if (count < 0) break
                    filled += count
                }
                chunk.copyOf(filled)
            }
        }
    } catch (error: ZstdException) {
        throw PayloadDecodeError("zstd decode failed: ${error.message}", error)
    } catch (error: IOException) {
        throw PayloadDecodeError("zstd decode failed: ${error.message}", error)
    }
}

private fun decodeOne(codec: LegacyCodec, data: ByteArray, limit: ULong?): ByteArray {
    if (codec.cls == LegacyCodecClass.ENCRYPT) {
        throw CodecUnavailableError("missing-key", "no key for encrypt codec '${codec.name}'")
    }
    return when (codec.name) {
        "identity" -> data
        "gzip" -> {
            val reader = BufferedGzip(GzipReader(data))
            readOutput(limit) { size -> reader.read(size) }
        }
        "zstd", "zstd-rsyncable" -> decodeZstd(data, codec.dictionary, limit)
        else -> throw CodecUnavailableError("unknown-codec", "unknown codec '${codec.name}'")
    }
}

/**
 * Reverses a resolved codec chain, last to first, without keys: an `encrypt` codec raises
 * [CodecUnavailableError]. With `maxOutput` every step, and the result, is held to that many bytes
 * and [PayloadLimitError] is raised past it. Damage in a gzip or zstd payload raises
 * [PayloadDecodeError] (Python raises an `OSError`, `EOFError` or `zlib.error` for gzip damage).
 */
fun decodeLegacyChain(chain: List<LegacyCodec>, data: ByteArray, maxOutput: ULong? = null): ByteArray {
    var current = data
    for (codec in chain.asReversed()) {
        current = decodeOne(codec, current, maxOutput)
        if (maxOutput != null && current.size.toULong() > maxOutput) throw limitError()
    }
    return current
}
