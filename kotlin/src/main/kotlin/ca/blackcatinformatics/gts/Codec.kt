// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

import com.github.luben.zstd.Zstd
import com.github.luben.zstd.ZstdInputStream
import java.io.InputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

private const val DECODE_CHUNK_BYTES = 64 * 1024

data class Codec(val name: String, val cls: String)

class CodecException internal constructor(
    internal val detailText: CborText,
    val reason: String,
    val failed: Boolean,
    cause: Throwable? = null,
) : RuntimeException(null, cause) {
    constructor(message: String, reason: String, failed: Boolean, cause: Throwable? = null) : this(CborText(message), reason, failed, cause)
    override val message: String get() = detailText.value
}

fun decodeChain(chain: List<Codec>, payload: ByteArray): ByteArray {
    val source = WireBytes.of(payload)
    val decoded = decodeChain(chain, source)
    return if (decoded === source) payload else decoded.toByteArray()
}

internal fun decodeChain(chain: List<Codec>, payload: WireBytes): WireBytes =
    decodeNamedChain(chain.map { CborText(it.name) }, payload)

internal fun decodeNamedChain(chain: List<CborText>, payload: WireBytes): WireBytes {
    var out = payload
    for (codec in chain.asReversed()) {
        out =
            when (codec.knownText("identity", "gzip", "zstd", "zstd-rsyncable", "cose-encrypt0")) {
                "identity" -> out
                "gzip" -> decompress(out, "gzip", ::GZIPInputStream)
                "zstd", "zstd-rsyncable" -> decompress(out, "zstd", ::ZstdInputStream)
                "cose-encrypt0" -> throw CodecException("missing content key for cose-encrypt0", "missing-key", false)
                else -> throw CodecException(codec.surroundedBy("unsupported codec "), "unknown-codec", false)
            }
    }
    return out
}

fun encodeChain(chain: List<Codec>, payload: ByteArray): ByteArray {
    var out = payload
    for (codec in chain) {
        out =
            when (codec.name) {
                "identity" -> out
                "gzip" -> gzip(out)
                "zstd", "zstd-rsyncable" -> Zstd.compress(out)
                else -> throw CodecException("unsupported codec ${codec.name}", "unknown-codec", true)
            }
    }
    return out
}

private fun gzip(data: ByteArray): ByteArray {
    val out = ByteArrayOutputStream()
    GZIPOutputStream(out).use { it.write(data) }
    return out.toByteArray()
}

/** Feeds codecs from the input's chunks without allocating for its logical length. */
internal class WireInputStream(private val data: WireBytes) : InputStream() {
    private var position = 0L

    override fun read(): Int = if (position == data.size) -1 else data[position++].toInt() and 0xff

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        java.util.Objects.checkFromIndexSize(offset, length, buffer.size)
        if (length == 0) return 0
        if (position == data.size) return -1
        val count = minOf(length.toLong(), data.size - position).toInt()
        var dest = offset
        data.forEachChunk(position, position + count) { chunk, start, size ->
            chunk.copyInto(buffer, dest, start, start + size)
            dest += size
        }
        position += count
        return count
    }

    override fun available(): Int = minOf(data.size - position, Int.MAX_VALUE.toLong()).toInt()
}

private fun decompress(data: WireBytes, name: String, codec: (InputStream) -> InputStream): WireBytes =
    try {
        codec(WireInputStream(data)).use { input ->
            val chunks = mutableListOf<ByteArray>()
            while (true) {
                val chunk = input.readNBytes(DECODE_CHUNK_BYTES)
                if (chunk.isEmpty()) break
                chunks.add(chunk)
            }
            WireBytes.of(chunks)
        }
    } catch (err: IOException) {
        throw CodecException("$name decode failed: ${err.message}", "damaged", true, err)
    }
