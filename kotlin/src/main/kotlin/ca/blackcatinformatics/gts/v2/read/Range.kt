// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Merkle range roots and detached proof checks for GTS v2 (P5 sections 1 and 3.1 to 3.4). */

// Each digest is delimited and checked before accessing these fixed-size records.
private const val ENCODED_DIGEST_SIZE = 34

/** The leaf count and root digest of a range. */
class RangeRoot(val count: ULong, val digest: ByteArray) {
    init {
        require(digest.size == 32) { "range root must be a 32-byte digest" }
    }

    override fun equals(other: Any?): Boolean = other is RangeRoot && count == other.count && digest.contentEquals(other.digest)

    override fun hashCode(): Int = 31 * count.hashCode() + digest.contentHashCode()

    override fun toString(): String = "RangeRoot($count, ${digest.joinToString("") { "%02x".format(it) }})"
}

enum class ProofCode {
    PROOF_HOLDS,
    PROOF_FAILED,
    PROOF_MALFORMED,
    ;

    val text: String get() = name.lowercase()
}

enum class ProofReason {
    LENGTH,
    COUNT,
    ORDER,
    INCLUSION,
    CONSISTENCY,
    RANGE,
    CONSISTENCY_OLD_ROOT,
    CONSISTENCY_NEW_ROOT,
    CONSISTENCY_DIVERGED,
    ;

    val text: String get() = name.lowercase()
}

data class ProofFinding(val code: ProofCode, val reason: ProofReason)

private class Peak(val height: Int, val digest: ByteArray)

private fun leaf(identifier: ByteArray): ByteArray {
    require(identifier.size == 32) { "range identifier must be a 32-byte digest" }
    return contextDigest("gts2 range leaf", CborOut.encode(listOf(identifier)))
}

private fun node(left: ByteArray, right: ByteArray): ByteArray = contextDigest("gts2 range node", CborOut.encode(listOf(left, right)))

private fun rootDigest(count: ULong, peaks: List<ByteArray>): ByteArray = contextDigest("gts2 range root", CborOut.encode(listOf(count, peaks)))

private fun push(stack: MutableList<Peak>, startHeight: Int, startDigest: ByteArray) {
    var height = startHeight
    var digest = startDigest
    while (stack.isNotEmpty() && stack.last().height == height) {
        val left = stack.removeAt(stack.lastIndex)
        digest = node(left.digest, digest)
        height += 1
    }
    stack.add(Peak(height, digest))
}

/** Splits `[first, end)` into the aligned subtrees `(start, height)` of a P5 range. */
private fun decompose(startAt: ULong, end: ULong): List<Pair<ULong, Int>> {
    var first = startAt
    val subtrees = ArrayList<Pair<ULong, Int>>()
    while (first < end) {
        var height = 63 - (end - first).countLeadingZeroBits()
        if (first != 0uL) height = minOf(height, first.countTrailingZeroBits())
        subtrees.add(first to height)
        first += 1uL shl height
    }
    return subtrees
}

/** Keeps the peaks of a P5 segment range in logarithmic space. */
class RangeAccumulator(openerIdentifier: ByteArray) {
    private val peaks = arrayListOf(Peak(0, leaf(openerIdentifier)))
    private var count = 1uL

    /** Adds one ordinary frame with an effective identifier. */
    fun append(effectiveIdentifier: ByteArray) {
        check(count != UINT_MAX) { "range leaf count would exceed uint" }
        push(peaks, 0, leaf(effectiveIdentifier))
        count += 1uL
    }

    fun root(): RangeRoot = RangeRoot(count, rootDigest(count, peaks.map { it.digest }))
}

private class Proof(val fields: List<ULong>, val encoded: ByteArray)

private fun decodeProof(data: ByteArray, uints: Int): Proof? {
    val decoder = Decoder(data, 0)
    val fields = ArrayList<ULong>()
    val start: Long
    try {
        decoder.record(uints + 1)
        repeat(uints) { fields.add(decoder.uint()) }
        val length = decoder.array()
        start = decoder.offset
        var done = 0uL
        while (done < length) {
            decoder.bytes(32)
            done += 1uL
        }
    } catch (_: WireError) {
        return null
    }
    if (decoder.offset != decoder.data.size) return null
    return Proof(fields, decoder.data.copyOfRange(start, decoder.data.size))
}

// Only a path whose count matches the proof's derived geometry arrives here.
private fun path(encoded: ByteArray): MutableList<ByteArray> =
    (0 until encoded.size step ENCODED_DIGEST_SIZE).mapTo(ArrayList()) { encoded.copyOfRange(it + 2, it + ENCODED_DIGEST_SIZE) }

private fun malformed(reason: ProofReason) = ProofFinding(ProofCode.PROOF_MALFORMED, reason)

private fun matches(holds: Boolean, kind: ProofReason) = ProofFinding(if (holds) ProofCode.PROOF_HOLDS else ProofCode.PROOF_FAILED, kind)

/** Verifies an inclusion proof against an independently supplied root. */
fun verifyInclusion(proof: ByteArray, root: RangeRoot, identifier: ByteArray): ProofFinding {
    val record = decodeProof(proof, 2) ?: return malformed(ProofReason.LENGTH)
    val (count, index) = record.fields
    if (count == 0uL || index >= count) return malformed(ProofReason.ORDER)
    if (count != root.count) return malformed(ProofReason.COUNT)

    val peaks = decompose(0uL, count)
    val peakIndex = peaks.indexOfFirst { (start, height) -> start <= index && index < start + (1uL shl height) }
    val (start, height) = peaks[peakIndex]
    if (record.encoded.size != (height + peaks.size - 1) * ENCODED_DIGEST_SIZE) return malformed(ProofReason.LENGTH)

    val path = path(record.encoded)
    var current = leaf(identifier)
    val relative = index - start
    for ((level, sibling) in path.take(height).withIndex()) {
        current = if (relative and (1uL shl level) != 0uL) node(sibling, current) else node(current, sibling)
    }
    val hashes = path.drop(height).toMutableList()
    hashes.add(peakIndex, current)
    return matches(rootDigest(count, hashes).contentEquals(root.digest), ProofReason.INCLUSION)
}

/** Verifies that the new range extends the one committed by the old root. */
fun verifyConsistency(proof: ByteArray, oldRoot: RangeRoot, newRoot: RangeRoot): ProofFinding {
    val record = decodeProof(proof, 2) ?: return malformed(ProofReason.LENGTH)
    val (oldCount, newCount) = record.fields
    if (!(1uL <= oldCount && oldCount <= newCount)) return malformed(ProofReason.ORDER)
    if (oldCount != oldRoot.count || newCount != newRoot.count) return malformed(ProofReason.COUNT)

    val peaks = decompose(0uL, oldCount)
    val suffix = decompose(oldCount, newCount)
    if (record.encoded.size != (peaks.size + suffix.size) * ENCODED_DIGEST_SIZE) return malformed(ProofReason.LENGTH)
    val path = path(record.encoded)
    val oldPeaks = path.take(peaks.size)
    if (!rootDigest(oldCount, oldPeaks).contentEquals(oldRoot.digest)) {
        return ProofFinding(ProofCode.PROOF_FAILED, ProofReason.CONSISTENCY_OLD_ROOT)
    }
    if (oldCount == newCount) {
        if (oldRoot.digest.contentEquals(newRoot.digest)) return ProofFinding(ProofCode.PROOF_HOLDS, ProofReason.CONSISTENCY)
        return ProofFinding(ProofCode.PROOF_FAILED, ProofReason.CONSISTENCY_DIVERGED)
    }

    val stack = ArrayList<Peak>()
    for (position in peaks.indices) stack.add(Peak(peaks[position].second, oldPeaks[position]))
    for ((position, subtree) in suffix.withIndex()) push(stack, subtree.second, path[peaks.size + position])
    if (!rootDigest(newCount, stack.map { it.digest }).contentEquals(newRoot.digest)) {
        return ProofFinding(ProofCode.PROOF_FAILED, ProofReason.CONSISTENCY_NEW_ROOT)
    }
    return ProofFinding(ProofCode.PROOF_HOLDS, ProofReason.CONSISTENCY)
}

/** Verifies the given ordered identifiers as consecutive leaves of a range. */
fun verifyRange(proof: ByteArray, root: RangeRoot, identifiers: List<ByteArray>): ProofFinding {
    val record = decodeProof(proof, 3) ?: return malformed(ProofReason.LENGTH)
    val (first, end, count) = record.fields
    if (count == 0uL || !(first < end && end <= count)) return malformed(ProofReason.ORDER)
    if (count != root.count) return malformed(ProofReason.COUNT)

    val prefix = decompose(0uL, first)
    val suffix = decompose(end, count)
    if (identifiers.size.toULong() != end - first || record.encoded.size != (prefix.size + suffix.size) * ENCODED_DIGEST_SIZE) {
        return malformed(ProofReason.LENGTH)
    }

    val path = path(record.encoded)
    val stack = ArrayList<Peak>()
    for ((position, subtree) in prefix.withIndex()) push(stack, subtree.second, path[position])
    for (identifier in identifiers) push(stack, 0, leaf(identifier))
    for ((position, subtree) in suffix.withIndex()) push(stack, subtree.second, path[prefix.size + position])
    return matches(rootDigest(count, stack.map { it.digest }).contentEquals(root.digest), ProofReason.RANGE)
}
