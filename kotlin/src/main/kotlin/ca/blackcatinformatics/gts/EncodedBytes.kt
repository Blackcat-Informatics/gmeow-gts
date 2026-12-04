// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

import java.io.ByteArrayOutputStream

/** Short structural fields share a buffer. Existing large byte strings keep their backing chunks. */
internal class EncodedBytes : java.io.OutputStream() {
    private val parts = ArrayList<WireBytes>()
    private val fields = ByteArrayOutputStream()

    override fun write(value: Int) {
        fields.write(value)
        flushFullBuffer()
    }

    override fun write(bytes: ByteArray, offset: Int, length: Int) {
        if (length < 4096) {
            fields.write(bytes, offset, length)
            flushFullBuffer()
        } else {
            flush()
            parts.add(WireBytes.of(bytes).slice(offset.toLong(), offset.toLong() + length))
        }
    }

    private fun flushFullBuffer() {
        if (fields.size() >= 65536) flush()
    }

    override fun flush() {
        if (fields.size() == 0) return
        parts.add(WireBytes.of(fields.toByteArray()))
        fields.reset()
    }

    fun append(data: WireBytes) {
        flush()
        parts.add(data)
    }

    fun finish(): WireBytes {
        flush()
        return WireBytes.join(parts)
    }
}
