// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import com.github.luben.zstd.ZstdCompressCtx

/** The shared P1 codec constraint and P7 storage choice for zstd. */

const val ZSTD_CODEC: ULong = 1uL
private val MAGIC = byteArrayOf(0x28, 0xb5.toByte(), 0x2f, 0xfd.toByte())
private const val REFERENCE_LIBRARY = "1.5.7-"
private val REFERENCE_MACHINES = setOf("x86_64", "amd64")
internal const val REFERENCE_LEVEL = 12
internal const val REFERENCE_WINDOW_LOG = 26

/** A zstd compressor with a fixed compression level and window log. */
class ZstdCompressor(private val level: Int, private val windowLog: Int) {
    fun compress(payload: ByteArray): ByteArray =
        ZstdCompressCtx().use { context ->
            context.setLevel(level)
            context.setWindowLog(windowLog)
            context.compress(payload)
        }
}

/**
 * Returns a compressor with the two parameters of the P7 reference encoder: the compression level 12
 * and the window log 26. Its output is the reference encoder's output only where
 * [referenceEncoderAvailable] is true.
 */
fun referenceCompressor(): ZstdCompressor = ZstdCompressor(REFERENCE_LEVEL, REFERENCE_WINDOW_LOG)

/**
 * Reports whether this runtime runs the reference encoder of P7 4.4: libzstd 1.5.7 on an x86-64
 * machine. The binding exposes no libzstd version, so the release of the bound library stands for
 * it: zstd-jni releases `1.5.7-N` bundle libzstd 1.5.7.
 */
fun referenceEncoderAvailable(): Boolean = bundledReferenceEncoder() != null

internal fun bundledReferenceEncoder(): String? {
    val binding = ZstdCompressCtx::class.java
    val version = binding.`package`.implementationVersion ?: return null
    if (!version.startsWith(REFERENCE_LIBRARY) || System.getProperty("os.arch").lowercase() !in REFERENCE_MACHINES) return null
    return referenceEncoderResource(version)?.takeIf { binding.getResource(it) != null }
}

private fun littleEndian(value: ULong, width: Int): ByteArray = ByteArray(width) { (value shr (8 * it)).toByte() }

/** Generates the sole compressed frame header assigned to a decoded length. */
fun zstdHeader(length: ULong): ByteArray {
    require(length >= 1uL) { "compressed payload length must be a positive uint" }
    return when {
        length <= 255uL -> MAGIC + byteArrayOf(0x20) + littleEndian(length, 1)
        length <= 65791uL -> MAGIC + byteArrayOf(0x60) + littleEndian(length - 256uL, 2)
        length <= (1uL shl 26) -> MAGIC + byteArrayOf(0xa0.toByte()) + littleEndian(length, 4)
        length < (1uL shl 32) - 1uL -> MAGIC + byteArrayOf(0x80.toByte(), 0x80.toByte()) + littleEndian(length, 4)
        else -> MAGIC + byteArrayOf(0xc0.toByte(), 0x80.toByte()) + littleEndian(length, 8)
    }
}

/** Chooses compressed storage when the prescribed header and saving hold, else returns null. */
fun compressedPayload(payload: ByteArray, compressor: ZstdCompressor): ByteArray? {
    val length = payload.size
    if (length < 64) return null
    val encoded = compressor.compress(payload)
    val header = zstdHeader(length.toULong())
    if (encoded.size < length - 16 && encoded.size >= header.size && encoded.copyOf(header.size).contentEquals(header)) return encoded
    return null
}
