// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Admit the independent P9 result read and produce the conversion proof. */

/** Segment observations needed by P9 step 4. */
class ResultSegment(
    val canonicalClaimed: Boolean,
    val structureVerified: Boolean,
    val labellingVerified: Boolean,
    val intact: Boolean,
    val contentDigest: ByteArray?,
)

/**
 * P9's projection of the whole read of the candidate bytes.
 *
 * `segments` is null on first-generation dispatch. Capacity refusal covers every frame payload,
 * formation and rebuild refusal, the item ceiling and labelling refusals named by P9 step 4(a).
 * Error or fatal findings include the file, its segments and their frames.
 */
class ResultRead(
    val segments: List<ResultSegment>?,
    val contentDigest: ByteArray?,
    val visibleComplete: Boolean,
    val capacityRefused: Boolean,
    val errorOrFatal: Boolean,
) {
    /** Returns the digest only when P9 step 4(b) holds. */
    fun admittedDigest(): ByteArray? {
        if (segments == null || segments.size != 1 || errorOrFatal || !visibleComplete || contentDigest == null) return null
        val segment = segments.single()
        val claimed = segment.contentDigest
        if (segment.canonicalClaimed && segment.structureVerified && segment.labellingVerified && segment.intact &&
            claimed != null && claimed.contentEquals(contentDigest)
        ) {
            return contentDigest
        }
        return null
    }
}

/** The four deterministic fields of the sidecar proof of P9 section 7. */
class ConversionProof(
    val sourceBytes: ByteArray,
    val content: ByteArray,
    val sourceSegments: ULong,
    val sourceSignatures: ULong,
) {
    init {
        require(sourceBytes.size == 32 && content.size == 32) { "conversion proof digests must be 32-byte strings" }
    }

    /** Writes the deterministic conversion_proof record. */
    fun encode(): ByteArray = CborOut.encode(listOf(sourceBytes, content, sourceSegments, sourceSignatures))

    override fun equals(other: Any?): Boolean =
        other is ConversionProof &&
            sourceBytes.contentEquals(other.sourceBytes) &&
            content.contentEquals(other.content) &&
            sourceSegments == other.sourceSegments &&
            sourceSignatures == other.sourceSignatures

    override fun hashCode(): Int = 31 * (31 * sourceBytes.contentHashCode() + content.contentHashCode()) + sourceSegments.hashCode()

    companion object {
        /** Reads exactly one deterministic conversion_proof record; throws [WireError] otherwise. */
        fun decode(data: ByteArray): ConversionProof {
            val decoder = Decoder(data, 0, ::WireError)
            decoder.record(4)
            val sourceBytes = decoder.bytes(32)
            val content = decoder.bytes(32)
            val segments = decoder.uint()
            val signatures = decoder.uint()
            if (decoder.offset != data.size) throw WireError(WireReason.WRONG_LENGTH, decoder.offset)
            return ConversionProof(sourceBytes, content, segments, signatures)
        }
    }
}

/** A conversion that produced canonical v2 bytes and their proof. */
class Converted(val file: ByteArray, val proof: ConversionProof) : ConversionResult

/** Runs P9 conversion with a whole result reader at the same capacity. */
fun convertWith(
    read: () -> ByteArray,
    readResult: (ByteArray, ConversionCapacity) -> ResultRead,
    capacity: ConversionCapacity = ConversionCapacity(),
    budget: WorkBudget? = null,
): ConversionResult {
    val candidate =
        when (val prepared = prepareConversion(read, capacity, budget)) {
            is ConversionStop -> return prepared
            is ConversionCandidate -> prepared
        }
    val observed = readResult(candidate.file, capacity)
    if (observed.capacityRefused) return ConversionStop(ConversionReason.SOURCE_EXCEEDS_CAPACITY, 0)
    val admitted = observed.admittedDigest()
    if (admitted == null || !admitted.contentEquals(candidate.expectedDigest)) return ConversionStop(ConversionReason.CONTENT_MISMATCH, 0)
    val source = candidate.source
    source.visibilityStop()?.let { return it }
    return Converted(
        candidate.file,
        ConversionProof(source.digest, candidate.expectedDigest, source.segments.toULong(), source.signatures.toULong()),
    )
}
