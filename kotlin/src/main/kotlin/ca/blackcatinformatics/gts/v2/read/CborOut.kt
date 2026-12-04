// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.EncodedBytes
import ca.blackcatinformatics.gts.WireBytes

import java.io.OutputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger

/** A validated UTF-8 field carried as CBOR text. */
internal class Utf8Field(val octets: ByteKey)

/**
 * The deterministic encoding of the typed results (P1). A value is an unsigned or signed integer
 * (`ULong`, `Long`, `Int`, `BigInteger`), a `Boolean`, a [ByteArray], a `String` or a `List` of
 * values. Every head takes its shortest form, so the output is the deterministic encoding.
 */
object CborOut {
    fun encode(value: Any?): ByteArray {
        val out = ByteArrayOutputStream()
        write(out, value)
        return out.toByteArray()
    }

    /** Encodes a judgement or claim without requiring one JVM array for the whole record. */
    fun encodeView(value: Any?): WireBytes {
        val out = EncodedBytes()
        write(out, value)
        return out.finish()
    }

    private fun head(out: OutputStream, major: Int, argument: ULong) {
        val prefix = major shl 5
        when {
            argument < 24uL -> out.write(prefix or argument.toInt())
            argument < 256uL -> {
                out.write(prefix or 24)
                out.write(argument.toInt())
            }
            argument < 65536uL -> {
                out.write(prefix or 25)
                for (shift in intArrayOf(8, 0)) out.write((argument shr shift).toInt() and 0xff)
            }
            argument < 4294967296uL -> {
                out.write(prefix or 26)
                for (shift in intArrayOf(24, 16, 8, 0)) out.write((argument shr shift).toInt() and 0xff)
            }
            else -> {
                out.write(prefix or 27)
                for (shift in intArrayOf(56, 48, 40, 32, 24, 16, 8, 0)) out.write((argument shr shift).toInt() and 0xff)
            }
        }
    }

    internal fun write(out: OutputStream, value: Any?) {
        when (value) {
            is Boolean -> out.write(if (value) 0xf5 else 0xf4)
            is ULong -> head(out, 0, value)
            is UInt -> head(out, 0, value.toULong())
            is Int -> signed(out, value.toLong())
            is Long -> signed(out, value)
            is BigInteger ->
                if (value.signum() >= 0) head(out, 0, value.toLong().toULong()) else head(out, 1, (-1L - value.toLong()).toULong())
            is WireBytes -> writeString(out, 2, value)
            is Utf8Field -> writeString(out, 3, value.octets.view)
            is ByteArray -> {
                head(out, 2, value.size.toULong())
                out.write(value)
            }
            is String -> {
                val bytes = value.toByteArray(Charsets.UTF_8)
                head(out, 3, bytes.size.toULong())
                out.write(bytes)
            }
            is BlobMediaList -> {
                head(out, 4, value.keys.size.toULong())
                for (key in value.keys) writeString(out, 3, key.view)
            }
            is BlobMedia -> {
                write(out, value.key?.let { listOf(2, Utf8Field(it)) } ?: listOf(1))
            }
            is List<*> -> {
                head(out, 4, value.size.toULong())
                for (element in value) write(out, element)
            }
            else -> throw IllegalArgumentException("not a typed result value: ${value?.javaClass}")
        }
    }

    private fun writeString(out: OutputStream, major: Int, value: WireBytes) {
        head(out, major, value.size.toULong())
        if (out is EncodedBytes) out.append(value) else value.forEachChunk(0, value.size, out::write)
    }

    private fun signed(out: OutputStream, value: Long) {
        if (value >= 0) head(out, 0, value.toULong()) else head(out, 1, (-1L - value).toULong())
    }
}
