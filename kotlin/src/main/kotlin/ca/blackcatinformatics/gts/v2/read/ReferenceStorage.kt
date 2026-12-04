// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import com.github.luben.zstd.ZstdCompressCtx
import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Platform
import com.sun.jna.Pointer
import java.nio.ByteBuffer

/** The size_t arguments of the P7 x86-64 reference ABI occupy eight bytes on every supported OS. */
private interface ReferenceZstd : Library {
    fun ZSTD_createCCtx(): Pointer?
    fun ZSTD_freeCCtx(context: Pointer): Long
    fun ZSTD_CCtx_setParameter(context: Pointer, parameter: Int, value: Int): Long
    fun ZSTD_compressBound(sourceSize: Long): Long
    fun ZSTD_compress2(context: Pointer, output: Pointer, capacity: Long, source: Pointer, length: Long): Long
    fun ZSTD_isError(result: Long): Int
    fun ZSTD_getErrorName(result: Long): String
}

internal fun referenceEncoderResource(version: String): String? {
    val (directory, suffix) = when {
        Platform.isLinux() -> "linux/amd64" to "so"
        Platform.isWindows() -> "win/amd64" to "dll"
        Platform.isMac() -> "darwin/x86_64" to "dylib"
        Platform.isFreeBSD() -> "freebsd/amd64" to "so"
        else -> return null
    }
    return "/$directory/libzstd-jni-$version.$suffix"
}

private val referenceZstd: ReferenceZstd by lazy {
    val binding = ZstdCompressCtx::class.java
    val resource = checkNotNull(bundledReferenceEncoder()) { "P7 storage verification requires bundled libzstd 1.5.7 on x86-64" }
    val file = checkNotNull(Native.extractFromResourcePath(resource, binding.classLoader)) { "Cannot unpack $resource" }
    Native.load(file.absolutePath, ReferenceZstd::class.java)
}

private fun ReferenceZstd.checked(result: Long): Long {
    check(ZSTD_isError(result) == 0) { "P7 reference encoder: ${ZSTD_getErrorName(result)}" }
    return result
}

/** Compare the reference output in place, retaining only the existing JVM chunks of the stored form. */
private fun Memory.matches(stored: WireBytes): Boolean {
    var position = 0L
    var matches = true
    stored.forEachChunk(0, stored.size) { bytes, offset, count ->
        if (matches) {
            matches = getByteBuffer(position, count.toLong()).mismatch(ByteBuffer.wrap(bytes, offset, count)) == -1
        }
        position += count
    }
    return matches
}

/**
 * P7 requires one call to ZSTD_compress2. The byte-array and ByteBuffer APIs of zstd-jni have
 * signed 32-bit lengths. Use its bundled library directly so both native lengths retain size_t.
 * [compressed] is the actual compressed payload, or null when the frame uses plain storage.
 */
internal fun matchesReferenceStorage(decoded: WireBytes, compressed: WireBytes?): Boolean {
    if (decoded.size < 64) return compressed == null
    val zstd = referenceZstd
    val bound = zstd.checked(zstd.ZSTD_compressBound(decoded.size))
    check(bound > 0) { "P7 reference encoder cannot represent ${decoded.size} source bytes" }
    Memory(decoded.size).use { source ->
        var position = 0L
        decoded.forEachChunk(0, decoded.size) { bytes, offset, count ->
            source.write(position, bytes, offset, count)
            position += count
        }
        Memory(bound).use { output ->
            val context = checkNotNull(zstd.ZSTD_createCCtx()) { "P7 reference encoder could not allocate a context" }
            try {
                zstd.checked(zstd.ZSTD_CCtx_setParameter(context, 100, REFERENCE_LEVEL))
                zstd.checked(zstd.ZSTD_CCtx_setParameter(context, 101, REFERENCE_WINDOW_LOG))
                val size = zstd.checked(zstd.ZSTD_compress2(context, output, bound, source, decoded.size))
                val header = zstdHeader(decoded.size.toULong())
                val useCompressed = size < decoded.size - 16 && size >= header.size &&
                    output.getByteArray(0, header.size).contentEquals(header)
                return if (useCompressed) compressed != null && compressed.size == size && output.matches(compressed)
                else compressed == null
            } finally {
                zstd.checked(zstd.ZSTD_freeCCtx(context))
            }
        }
    }
}
