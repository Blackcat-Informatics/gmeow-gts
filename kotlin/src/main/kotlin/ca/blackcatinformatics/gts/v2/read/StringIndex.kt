// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import java.util.TreeSet

/** P5 section 4.6 unit substring indexes and the P7 section 3.9b probe over their filters. */

private const val BLAKE3_256 = 1uL
private const val BINARY_FUSE16_W11 = 1uL
private const val EXCLUSION_ATTESTED = 2uL
private const val MIN_SEGMENT = 4uL
private const val MAX_SEGMENT = 262144uL
private const val WINDOW = 16L
private const val WINDOW_GRAMS = 11
private const val MIN_PROBE_LITERAL = 3
private const val SLOT_SIZE = 2L
private const val GRAM_MASK = 0xFFFFFFFFFFFFuL
private const val BLOB_FRAME = 9uL
private const val CHUNK_FRAME = 8uL
private const val PACK_FRAME_TYPE = 13uL
private const val LAST_KNOWN_FRAME = 26uL
private const val FILTER_COUNT_BOUND = 0xFFFFFFFFuL

@Suppress("LongParameterList")
private fun mix(value: ULong, first: Int, second: Int, third: Int, left: ULong, right: ULong): ULong {
    var x = value
    x = (x xor (x shr first)) * left
    x = (x xor (x shr second)) * right
    return x xor (x shr third)
}

private fun rank(key: ULong): ULong = mix(key, 30, 27, 31, 0xBF58476D1CE4E5B9uL, 0x94D049BB133111EBuL)

/**
 * Feeds the P5-23e keys of [data] to [sink] in byte order, with repeats: the overlapping three-byte grams and, for
 * each complete 16-byte window, the least of its eleven six-byte grams by `(rank, key)`. The walk stops when [sink]
 * returns false and reports whether it ran to the end.
 */
internal fun forEachUnitKey(data: WireBytes, sink: (ULong) -> Boolean): Boolean {
    val ranks = ULongArray(WINDOW_GRAMS)
    val grams = ULongArray(WINDOW_GRAMS)
    var seen = 0L
    var tail = 0uL
    var completed = true
    data.forEachChunk(0, data.size) { bytes, offset, count ->
        if (!completed) return@forEachChunk
        for (at in offset until offset + count) {
            tail = ((tail shl 8) or (bytes[at].toULong() and 0xFFuL)) and GRAM_MASK
            seen += 1
            if (seen >= 3 && !sink((3uL shl 48) or (tail and 0xFFFFFFuL))) {
                completed = false
                return@forEachChunk
            }
            if (seen >= 6) {
                val key = (6uL shl 48) or tail
                val slot = ((seen - 6) % WINDOW_GRAMS).toInt()
                grams[slot] = key
                ranks[slot] = rank(key)
            }
            if (seen >= WINDOW) {
                var best = 0
                for (candidate in 1 until WINDOW_GRAMS) {
                    if (ranks[candidate] < ranks[best] || (ranks[candidate] == ranks[best] && grams[candidate] < grams[best])) best = candidate
                }
                if (!sink(grams[best])) {
                    completed = false
                    return@forEachChunk
                }
            }
        }
    }
    return completed
}

/** The distinct P5-23e keys of [data] in ascending order. */
fun unitKeys(data: ByteArray): List<ULong> {
    val keys = TreeSet<ULong>()
    forEachUnitKey(WireBytes.of(data)) {
        keys.add(it)
        true
    }
    return keys.toList()
}

/** The number of filter tests that a literal of [length] bytes needs. */
fun probeCount(length: Int): ULong = (maxOf(0, length - 2) + maxOf(0, length - 15)).toULong()

/** A `binary_fuse16_w11` filter over the keys of one unit; the fingerprints are a view of the payload. */
class UnitFilter(
    val seed: ULong,
    val segmentLength: ULong,
    val segmentCount: ULong,
    private val fingerprints: WireBytes,
) {
    private fun slot(index: ULong): ULong {
        val at = index.toLong() * SLOT_SIZE
        return (fingerprints.octet(at) or (fingerprints.octet(at + 1) shl 8)).toULong()
    }

    /** Tests one key with the P5-23d lookup. */
    fun contains(key: ULong): Boolean {
        val length = segmentLength
        val h = mix(key + seed, 33, 33, 33, 0xFF51AFD7ED558CCDuL, 0xC4CEB9FE1A85EC53uL)
        val first = Math.unsignedMultiplyHigh(h.toLong(), (segmentCount * length).toLong()).toULong()
        val second = (first + length) xor ((h shr 18) and (length - 1uL))
        val third = (first + 2uL * length) xor (h and (length - 1uL))
        return (slot(first) xor slot(second) xor slot(third)) == ((h xor (h shr 32)) and 0xFFFFuL)
    }
}

/**
 * Checks the P5-23d grammar of a decoded `string_index` payload. Throws [ContentError] with `out_of_range` or
 * `wrong_length`. No count is trusted for an allocation: the fingerprints are a view of the payload.
 */
fun checkStringIndexPayload(payload: WireBytes): UnitFilter {
    val reader = Decoder(payload, 0, ::ContentError)
    reader.record(4)
    val seed = reader.uint()
    var start = reader.offset
    val length = reader.uint()
    if (length < MIN_SEGMENT || length > MAX_SEGMENT || (length and (length - 1uL)) != 0uL) {
        throw ContentError(WireReason.OUT_OF_RANGE, start)
    }
    start = reader.offset
    val count = reader.uint(minimum = 1uL)
    if (count > FILTER_COUNT_BOUND / length - 2uL) throw ContentError(WireReason.OUT_OF_RANGE, start)
    start = reader.offset
    val fingerprints = reader.byteView()
    if (fingerprints.size.toULong() != SLOT_SIZE.toULong() * (count + 2uL) * length) throw ContentError(WireReason.WRONG_LENGTH, start)
    if (reader.offset != payload.size) throw ContentError(WireReason.WRONG_LENGTH, reader.offset)
    return UnitFilter(seed, length, count, fingerprints)
}

/** The content values of a `string_index` frame (P1 3.2): the target tuple, the filter scheme and the exclusion law. */
@Suppress("LongParameterList")
class StringIndexContent(
    val targetPosition: ULong,
    val member: ULong?,
    val algorithm: ULong,
    val digest: ByteString,
    val length: ULong,
    val scheme: ULong,
    val law: ULong,
)

/** Checks the P1 section 3.2 content values of a `string_index` in field order. */
fun checkStringIndexContent(content: WireBytes): StringIndexContent {
    val reader = Decoder(content, 0, ::ContentError)
    reader.record(6)
    val position = reader.uint()
    val start = reader.offset
    val size = reader.array()
    if (size == 0uL) reader.fail(WireReason.WRONG_LENGTH, start)
    // A later version may add an option tag (P2-62), so the tag is judged as a code.
    val tag = contentCode(reader, 2uL, newer = true)
    if (size != tag) reader.fail(WireReason.WRONG_LENGTH, start)
    val member = if (tag == 2uL) reader.uint() else null
    reader.record(2)
    val algorithm = contentCode(reader, BLAKE3_256, newer = true)
    val digest = ByteString(reader.bytes(32))
    val length = reader.uint()
    val scheme = contentCode(reader, BINARY_FUSE16_W11, newer = true)
    val law = contentCode(reader, EXCLUSION_ATTESTED, newer = true)
    return StringIndexContent(position, member, algorithm, digest, length, scheme, law)
}

/** The verdict of the P5-23f comparison of an index with the unit it names. */
enum class StringIndexStatus {
    VERIFIED,
    UNVERIFIED,
    CONTRADICTED,
    ;

    val text: String get() = name.lowercase()
}

/** One admitted index with the verdict of its P5-23f comparison. `ordinary` is the number of ordinary frames before it. */
@Suppress("LongParameterList")
class StringIndex(
    val segment: Int,
    val position: Int,
    val ordinary: Int,
    val identifier: ByteString,
    val content: StringIndexContent,
    val filter: UnitFilter,
    val status: StringIndexStatus,
)

private class Occurrence(val frameType: ULong?, val unit: BlobContent?, val lost: Boolean)

/** The P5-23d order of a binding: absent members precede present ones. */
private fun orderOf(left: StringIndexContent, right: StringIndexContent): Int {
    val byPosition = left.targetPosition.compareTo(right.targetPosition)
    if (byPosition != 0) return byPosition
    val a = left.member
    val b = right.member
    return when {
        a == null && b == null -> 0
        a == null -> -1
        b == null -> 1
        else -> a.compareTo(b)
    }
}

/**
 * Admits the string indexes of one segment and compares them as they arrive. Every ordinary occurrence is retained by
 * reference as it arrives, so a comparison needs no second read of the target.
 */
class StringIndexStore(private val segment: Int) {
    var ordinary = 0
        private set
    private var last: StringIndexContent? = null
    private val occurrences = ArrayList<Occurrence>()
    val indexes = ArrayList<StringIndex>()

    /** Advances one ordinary position, retaining a decoded blob, chunk or pack; `lost` when a lost item stands before it. */
    fun observe(frameType: ULong?, unit: BlobContent?, lost: Boolean) {
        occurrences.add(Occurrence(frameType, unit, lost))
        ordinary += 1
    }

    /**
     * Checks, orders and compares one index; `lost` when a lost item stands before it. Throws [ContentError] or
     * [UnknownContentCode] for a fault.
     */
    fun admit(position: Int, identifier: ByteString, content: WireBytes, payload: WireBytes, lost: Boolean): StringIndex {
        val binding = checkStringIndexContent(content)
        val filter = checkStringIndexPayload(payload)
        val previous = last
        if (previous != null && orderOf(binding, previous) <= 0) throw ContentError(WireReason.UNORDERED_OR_REPEATED, 0)
        last = binding
        val index = StringIndex(segment, position, ordinary, identifier, binding, filter, compare(binding, filter, lost))
        indexes.add(index)
        return index
    }

    private fun compare(binding: StringIndexContent, filter: UnitFilter, lost: Boolean): StringIndexStatus {
        // A lost frame may have held a target that is not among the ordinary frames read.
        if (binding.targetPosition >= ordinary.toULong()) return if (lost) StringIndexStatus.UNVERIFIED else StringIndexStatus.CONTRADICTED
        val occurrence = occurrences[binding.targetPosition.toInt()]
        val kind = occurrence.frameType
        // P5-23f: only the target makes the comparison unavailable, as an unknown frame or one after a lost item.
        if (occurrence.lost || kind == null || kind > LAST_KNOWN_FRAME) return StringIndexStatus.UNVERIFIED
        if (kind == CHUNK_FRAME || kind == BLOB_FRAME) {
            if (binding.member != null) return StringIndexStatus.CONTRADICTED
        } else if (kind != PACK_FRAME_TYPE || binding.member == null) {
            return StringIndexStatus.CONTRADICTED
        }
        val member =
            when (val unit = occurrence.unit) {
                is MemberContent -> unit.member
                is PackContent -> {
                    val at = binding.member ?: return StringIndexStatus.UNVERIFIED
                    if (at >= unit.members.size.toULong()) return StringIndexStatus.CONTRADICTED
                    unit.members[at.toInt()]
                }
                else -> return StringIndexStatus.UNVERIFIED
            }
        if (member.kind != MemberKind.CHUNK && member.kind != MemberKind.BLOB) return StringIndexStatus.CONTRADICTED
        val body = member.body
        if (!unitDigest(body).contentEquals(member.digest)) return StringIndexStatus.UNVERIFIED
        if (binding.algorithm != BLAKE3_256 || !binding.digest.bytes.contentEquals(member.digest) || binding.length != body.size.toULong()) {
            return StringIndexStatus.CONTRADICTED
        }
        return if (forEachUnitKey(body) { filter.contains(it) }) StringIndexStatus.VERIFIED else StringIndexStatus.CONTRADICTED
    }
}

/** The decision of a probe (P7 3.9b rules 1 to 4). */
enum class StringIndexDecision {
    EXCLUDE,
    POSSIBLE,
    UNKNOWN,
    ;

    val text: String get() = name.lowercase()
}

/** The decision of a probe of one literal and whether the index identifier is reported. */
class StringIndexProbe(val decision: StringIndexDecision, val reported: Boolean)

/**
 * Decides one [literal] against a verified [index] (P7 3.9b rules 1 to 4). [signer] is the key identifier of the first
 * qualifying signature, if any; [literalLimit] is the decoded-bytes-per-frame capacity of the read.
 */
fun probeStringIndex(index: StringIndex, literal: ByteArray, probeLimit: ULong, literalLimit: ULong, signer: ByteString?): StringIndexProbe {
    val count = literal.size
    if (index.status != StringIndexStatus.VERIFIED || count < MIN_PROBE_LITERAL || count.toULong() > literalLimit || probeLimit < probeCount(count)) {
        return StringIndexProbe(StringIndexDecision.UNKNOWN, false)
    }
    if (forEachUnitKey(WireBytes.of(literal)) { index.filter.contains(it) }) return StringIndexProbe(StringIndexDecision.POSSIBLE, true)
    if (index.content.law == EXCLUSION_ATTESTED && signer != null) return StringIndexProbe(StringIndexDecision.EXCLUDE, true)
    return StringIndexProbe(StringIndexDecision.UNKNOWN, true)
}

/** The target tuple of a probe: `[target_position, member, [algorithm, digest], length]` (P7 3.9b). */
data class StringIndexTarget(val position: ULong, val member: ULong?, val algorithm: ULong, val digest: ByteString, val length: ULong)

/** The plan of one probe: the decision, the target, and the index and signer identifiers that it reports. */
data class StringIndexPlan(val decision: StringIndexDecision, val target: StringIndexTarget, val indexId: ByteString?, val signer: ByteString?)

/** The inputs of a read that a probe must find unchanged in its evidence (P7 3.9b). */
class ReadEvidence(val data: WireBytes, val capacity: ContentCapacity, val inputs: ReadInputs, val keys: AdmittedKeys)

private fun sameKeys(inputs: ReadInputs, admitted: AdmittedKeys): Boolean {
    val trusted = admitted.trustedKeys
    val held = admitted.heldKeys
    return inputs.trustedKeys.size == trusted.size && inputs.trustedKeys.indices.all { inputs.trustedKeys[it].contentEquals(trusted[it]) } &&
        inputs.heldKeys == held
}

private fun sameInputs(evidence: ReadEvidence, data: WireBytes, capacity: ContentCapacity, inputs: ReadInputs): Boolean =
    data.size == evidence.data.size && data.compareTo(evidence.data) == 0 && capacity == evidence.capacity &&
        inputs.readers == evidence.inputs.readers && inputs.registryVersion == evidence.inputs.registryVersion &&
        inputs.holdsReferenceEncoder == evidence.inputs.holdsReferenceEncoder &&
        (inputs.sealingInput ?: SealingInput()) == (evidence.inputs.sealingInput ?: SealingInput()) &&
        inputs.marks == evidence.inputs.marks && inputs.readFailure == evidence.inputs.readFailure && sameKeys(inputs, evidence.keys)

/**
 * Probes one occurrence with retained whole or forward evidence (P7 3.9b). Supply the immutable bytes, the evidence
 * read of the same bytes under the same [capacity] and [inputs], the segment ordinal, the target, the literal and the
 * probe limit. The sealing input of [inputs] stands for the authorized audience. The plan is `unknown` with no
 * identifiers when the evidence is not a read of exactly these inputs. No target body is read, no signature is checked
 * and no key outside the evidence is used.
 */
@Suppress("LongParameterList")
fun selectStringIndex(
    data: ByteArray,
    evidence: ContentRead?,
    segment: Int,
    target: StringIndexTarget,
    literal: ByteArray,
    probeLimit: ULong,
    capacity: ContentCapacity = ContentCapacity(),
    inputs: ReadInputs = ReadInputs(),
): StringIndexPlan {
    val unknown = StringIndexPlan(StringIndexDecision.UNKNOWN, target, null, null)
    val binding = evidence?.evidence
    if (evidence == null || binding == null || segment < 0 || segment >= evidence.authentication.size) return unknown
    if (evidence.wire.readerRegistry != inputs.registryVersion.toULong() || !sameInputs(binding, WireBytes.of(data), capacity, inputs)) return unknown
    for (index in evidence.stringIndexes) {
        if (index.segment != segment || index.content.targetPosition != target.position || index.content.member != target.member) continue
        if (index.content.algorithm != target.algorithm || index.content.digest != target.digest || index.content.length != target.length) return unknown
        val signer =
            evidence.authentication[segment].signatures
                .flatMap { it.second }
                .firstOrNull { it.authenticated && it.coverageFirst == 0 && it.coverageEnd > index.ordinary }
                ?.keyId
        val probe = probeStringIndex(index, literal, probeLimit, capacity.decodedBytesPerFrame, signer)
        val exclude = probe.decision == StringIndexDecision.EXCLUDE
        return StringIndexPlan(probe.decision, target, index.identifier.takeIf { probe.reported }, signer.takeIf { exclude })
    }
    return unknown
}
