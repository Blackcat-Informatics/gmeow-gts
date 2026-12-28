// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.WireInputStream
import ca.blackcatinformatics.gts.v2.CborField
import ca.blackcatinformatics.gts.v2.NESTING_REFUSED_DEPTH
import ca.blackcatinformatics.gts.v2.RegistryVersions
import ca.blackcatinformatics.gts.v2.cborPayloadTypes
import ca.blackcatinformatics.gts.v2.firstTypedFailure
import com.github.luben.zstd.ZstdInputStream
import java.io.IOException
import java.math.BigInteger

/** The first oversized stored element, in the order of P7 and PF-dist. */
internal fun PayloadFields.oversizedElement(ceiling: ULong): ULong? =
    listOf(storedPayload.view.size, content.view.size, encodedSignaturesSize)
        .firstOrNull { it.toULong() > ceiling }?.toULong()

/** Capacity accounting and payload checks for GTS v2 (P1 sections 3.5, 5.3 and 5.4). */

enum class PayloadState { VERIFIED, UNCHECKED, DAMAGED }

enum class PayloadReason {
    STORED_SIZE,
    DECODED_SIZE,
    TOTAL_DECODED,
    UNKNOWN_CODEC,
    CODEC_CONSTRAINT,
    DECODE_FAILED,
    DECODED_LENGTH,
    PAYLOAD_DIGEST,
    REFERENCE_TARGET,

    /** The decoded payload holds an item at depth `NESTING_LIMIT + 1` (P1 6.3a, form 2). */
    NESTING_DEPTH,
    ;

    val text: String get() = name.lowercase()
}

/**
 * The result of looking up the target of a `stored_reference` (P1 3.1a). A [Verified] target carries its decoded bytes.
 * An [Unchecked] target carries its own reason, count and codec, which the referring frame repeats. Any other outcome of
 * the lookup is [Damaged].
 */
internal sealed interface ReferenceTarget {
    class Verified(val decoded: ByteString) : ReferenceTarget

    class Unchecked(val reason: PayloadReason?, val count: ULong?, val codec: ULong?) : ReferenceTarget

    data object Damaged : ReferenceTarget
}

/**
 * The outcome of a payload check. `count` is the refused size or count of a capacity refusal and
 * `codec` the codec or storage tag of an unknown codec: the subject of its finding. `refused` is the decoded payload of a
 * payload refused for its depth, which the content stage reads when a value of the content record decides the frame first
 * (P1 6.3a, SHALLOW FINDINGS). `inherited` marks the `unchecked` state and reason that a `stored_reference` takes from its
 * target: the target's finding identifies the refusal, and the reference has no finding of its own for it (P1-40c).
 */
data class PayloadCheck(
    val state: PayloadState,
    val storedMatches: Boolean?,
    val reason: PayloadReason? = null,
    val count: ULong? = null,
    val decoded: ByteString? = null,
    val codec: ULong? = null,
    val refused: ByteString? = null,
    val inherited: Boolean = false,
)

/**
 * The stored, decoded and cumulative byte limits for one read. Use one instance across every segment
 * and charge frames and recovery candidates in reader order. The stored check runs even when capacity
 * refuses decoding.
 */
class PayloadBudget(
    private val storedBytesPerFrame: ULong,
    private val decodedBytesPerFrame: ULong,
    private val decodedBytesPerRead: ULong,
) {
    internal var forwardTrace: ForwardDecoded? = null
    var totalDecoded = 0uL
        private set

    var totalRefused = false
        private set

    internal fun snapshot() = PayloadBudget(storedBytesPerFrame, decodedBytesPerFrame, decodedBytesPerRead).also {
        it.totalDecoded = totalDecoded
        it.totalRefused = totalRefused
    }

    internal fun restore(total: ULong, sticky: Boolean) {
        totalDecoded = total
        totalRefused = sticky
    }

    private fun restoreWireCursor() {
        forwardTrace?.correctionAtNextCharge()?.let {
            totalDecoded = it.total
            totalRefused = it.sticky
        }
    }

    /** A latched total also decides frames or candidates that would otherwise bypass their byte charge. */
    internal fun refusedAtAdmission(): Boolean {
        restoreWireCursor()
        forwardTrace?.record(null, totalDecoded.takeIf { totalRefused })
        return totalRefused
    }

    /** Charges work against the read total or returns the refused count. */
    fun chargeDecoded(length: ULong): ULong? {
        restoreWireCursor()
        val overflow = UINT_MAX - totalDecoded < length
        val total = if (overflow) UINT_MAX else totalDecoded + length
        if (totalRefused || overflow || total > decodedBytesPerRead) {
            totalRefused = true
            forwardTrace?.record(length, total)
            return total
        }
        totalDecoded = total
        forwardTrace?.record(length, null)
        return null
    }

    /** Checks the two per-frame limits for a plain recovery candidate. */
    fun allowsPlainCandidate(length: ULong): Boolean = length <= storedBytesPerFrame && length <= decodedBytesPerFrame

    /**
     * Checks a frame whose payload fields have passed envelope validation, in a segment of registry version
     * `segmentRegistry` read by a reader of registry version `readerRegistry`. `scope` is the budget of the limits of an
     * honoured `hostile` mark over the frames of the scope of the frame (P7 2.1), or null.
     */
    fun check(frame: Frame, segmentRegistry: ULong, readerRegistry: ULong, scope: PayloadBudget? = null): PayloadCheck =
        prepare(frame, scope, RegistryVersions(segmentRegistry, readerRegistry))()

    /**
     * Admits a frame against the capacity now and returns the decoding of its payload. `target` looks up the payload of
     * the frame that a `stored_reference` names, when the frame has one (P1 3.1a). `versions` judge the typed grammar of a
     * payload that nests too deep (P1 6.3a).
     */
    internal fun prepare(frame: Frame, scope: PayloadBudget?, versions: RegistryVersions, target: (() -> ReferenceTarget)? = null): () -> PayloadCheck =
        prepareFields(frame.payloadFields(), frame.checkStorage(), TypedFrame(frame, versions), scope, target)

    /** Requires a matching stored check before charging a repair's payload. */
    internal fun recheck(frame: Frame, versions: RegistryVersions): Boolean {
        val stored = frame.checkStorage()
        if (frame.storage != null && stored != true) return false
        val checked = prepareFields(frame.payloadFields(), stored, TypedFrame(frame, versions), null)()
        return checked.state == PayloadState.VERIFIED || (frame.storage is CompressedStorage && checked.state == PayloadState.UNCHECKED)
    }

    internal fun prepareInvalidEnvelope(
        data: WireBytes,
        starts: List<Long>,
        newer: Boolean,
        scope: PayloadBudget?,
        reference: Boolean = false,
    ): () -> PayloadCheck {
        val (fields, stored) = readPayloadFields(data, starts, newer, reference)
        if (fields == null) return { PayloadCheck(PayloadState.DAMAGED, stored) }
        // P1-40b: an envelope fault on a reference leaves its payload damaged.
        if (fields.storage is ReferenceStorage) return { PayloadCheck(PayloadState.DAMAGED, null) }
        val check = prepareFields(fields, storageMatches(fields.storage, fields.storedPayload.view), null, scope)
        return {
            val result = check()
            if (result.reason == PayloadReason.CODEC_CONSTRAINT) PayloadCheck(result.state, result.storedMatches) else result
        }
    }

    fun checkInvalidEnvelope(data: WireBytes, starts: List<Long>, newer: Boolean, scope: PayloadBudget? = null, reference: Boolean = false): PayloadCheck =
        prepareInvalidEnvelope(data, starts, newer, scope, reference)()

    /**
     * The stored size, the decoded size and the total, in that order: the refusal of a frame that exceeds this budget, or
     * null when the frame is admitted and added to the total. A refused total refuses every later frame.
     */
    private fun admit(frame: PayloadFields, stored: Boolean?): PayloadCheck? {
        val length = frame.decodedLength
        if (!refusedAtAdmission()) {
            frame.oversizedElement(storedBytesPerFrame)?.let { size ->
                return PayloadCheck(PayloadState.UNCHECKED, stored, PayloadReason.STORED_SIZE, size)
            }
            if (length > decodedBytesPerFrame) return PayloadCheck(PayloadState.UNCHECKED, stored, PayloadReason.DECODED_SIZE, length)
        }
        val refused = chargeDecoded(length) ?: return null
        return PayloadCheck(PayloadState.UNCHECKED, stored, PayloadReason.TOTAL_DECODED, refused)
    }

    /**
     * Checks a frame against the capacity of the read and then against `scope`, the limits of an honoured `hostile` mark
     * kept over the frames of the scope alone: a frame that `scope` refuses is `unchecked` as a capacity refusal is, and
     * stays in the total of the read (P7 2.1).
     */
    fun checkFields(frame: PayloadFields, stored: Boolean?, scope: PayloadBudget? = null): PayloadCheck =
        prepareFields(frame, stored, null, scope)()

    private fun prepareFields(
        frame: PayloadFields,
        stored: Boolean?,
        whole: TypedFrame?,
        scope: PayloadBudget?,
        target: (() -> ReferenceTarget)? = null,
    ): () -> PayloadCheck {
        val refused = admit(frame, stored) ?: scope?.admit(frame, stored)
        if (refused != null) return { refused }
        return { verifyFields(frame, stored, whole, target) }
    }

    private fun verifyFields(frame: PayloadFields, stored: Boolean?, typed: TypedFrame?, target: (() -> ReferenceTarget)? = null): PayloadCheck {
        val whole = typed?.frame
        val length = frame.decodedLength
        val payload = frame.storedPayload.view
        val storage = frame.storage
        val decoded = if (storage is ReferenceStorage) {
            when (val resolved = target?.invoke() ?: ReferenceTarget.Damaged) {
                is ReferenceTarget.Damaged -> return PayloadCheck(PayloadState.DAMAGED, stored, PayloadReason.REFERENCE_TARGET)
                is ReferenceTarget.Unchecked ->
                    return PayloadCheck(PayloadState.UNCHECKED, stored, resolved.reason, resolved.count, codec = resolved.codec, inherited = true)
                is ReferenceTarget.Verified -> {
                    if (resolved.decoded.view.size.toULong() != length) return PayloadCheck(PayloadState.DAMAGED, stored, PayloadReason.DECODED_LENGTH)
                    resolved.decoded
                }
            }
        } else if (storage == null || whole?.frameType == 18uL) {
            if (payload.size.toULong() != length) return PayloadCheck(PayloadState.DAMAGED, stored, PayloadReason.DECODED_LENGTH)
            frame.storedPayload
        } else {
            if (storage is UnknownStorage) return PayloadCheck(PayloadState.UNCHECKED, stored, PayloadReason.UNKNOWN_CODEC, codec = storage.tag)
            require(storage is CompressedStorage)
            if (storage.codec != ZSTD_CODEC) return PayloadCheck(PayloadState.UNCHECKED, stored, PayloadReason.UNKNOWN_CODEC, codec = storage.codec)
            if (length == 0uL) return PayloadCheck(PayloadState.DAMAGED, stored, PayloadReason.CODEC_CONSTRAINT)
            val header = zstdHeader(length)
            if (payload.size < header.size || !payload.copyOfRange(0, header.size.toLong()).contentEquals(header)) {
                return PayloadCheck(PayloadState.DAMAGED, stored, PayloadReason.CODEC_CONSTRAINT)
            }
            decompressExactly(payload, header.size, length) ?: return PayloadCheck(PayloadState.DAMAGED, stored, PayloadReason.DECODE_FAILED)
        }
        val digest = blake3Derive("gts2 payload") { decoded.view.forEachChunk(0, decoded.view.size, it::update) }
        if (!digest.contentEquals(frame.payloadDigest.bytes)) return PayloadCheck(PayloadState.DAMAGED, stored, PayloadReason.PAYLOAD_DIGEST)
        if (typed != null && refusedForDepth(typed.frame.frameType, typed.frame.content, decoded, typed.versions)) {
            return PayloadCheck(PayloadState.UNCHECKED, stored, PayloadReason.NESTING_DEPTH, NESTING_REFUSED_DEPTH.toULong(), refused = decoded)
        }
        return PayloadCheck(PayloadState.VERIFIED, stored, decoded = decoded)
    }
}

/** A frame whose envelope is valid, with the registry versions of its segment and of the reader. */
internal class TypedFrame(val frame: Frame, val versions: RegistryVersions)

/**
 * Whether a frame of [frameType] is refused for the depth of its decoded payload (P1 6.3a, form 2), in a segment of any
 * declared registry version: the payload is a CBOR root that holds an item at depth `NESTING_LIMIT + 1`, and the typed
 * grammar of the type, which reads [content] and the payload bytes before that item and no later byte, finds no failure
 * there. A typed failure before the refused item stands, and the grammar of the frame type reports it. For the frame types
 * of registry version 3 that this reader decodes as CBOR, the state of the fold decides some rules (P5-23a), so this is
 * whether the payload holds such an item: the fold runs their one grammar over the bytes before it and lifts the refusal
 * where a failure stands.
 */
internal fun refusedForDepth(frameType: ULong, content: ByteString, decoded: ByteString, versions: RegistryVersions): Boolean {
    if (!depthBounded(frameType, versions)) return false
    val refusal = nestingRefusal(decoded.view) ?: return false
    if (frameType !in cborPayloadTypes) return true
    // The typed walk reads the bytes before the refused item from one array, so they number fewer than 2^31.
    val before = decoded.view.copyOfRange(0, refusal)
    val record = content.view.toByteArray()
    return firstTypedFailure(frameType, CborField(before, 0, before.size), versions, CborField(record, 0, record.size)) == null
}

/**
 * The payload check of a frame that a field rule of P1 3.1 has given its `malformed_value`. No rule of the part of its type
 * is judged for such a frame, so a verified decoded payload of a [frameType] that this reader decodes as CBOR, and that
 * holds an item at depth `NESTING_LIMIT + 1`, is refused whatever its shallower items hold (P1 6.3a, SHALLOW FINDINGS).
 */
internal fun unjudgedDepth(check: PayloadCheck, frameType: ULong?, versions: RegistryVersions): PayloadCheck {
    val decoded = check.decoded ?: return check
    if (frameType == null || !depthBounded(frameType, versions) || nestingRefusal(decoded.view) == null) return check
    return PayloadCheck(PayloadState.UNCHECKED, check.storedMatches, PayloadReason.NESTING_DEPTH, NESTING_REFUSED_DEPTH.toULong(), refused = decoded)
}

/**
 * Whether this reader decodes the payload of a frame of [frameType] as a CBOR root, which the nesting bound applies to.
 * A `keys` frame is not in the set: P8-59 reads its payload in the order of its bytes, and every leaf of that grammar stands
 * at depth at most 3, so the judgement of a judged frame fails before an item at depth `NESTING_LIMIT + 1`. This reader makes
 * no depth refusal for a `keys` frame that P8-59 does not judge.
 */
internal fun depthBounded(frameType: ULong, versions: RegistryVersions): Boolean =
    frameType in cborPayloadTypes || (frameType in LATER_CBOR_PAYLOADS && versions.reader >= 3uL)

/** The frame types of registry version 3 whose decoded payload this reader decodes as CBOR (P5 4.5, P5 4.6, P10 4.1, P12). */
private val LATER_CBOR_PAYLOADS = setOf(SNAPSHOT_FRAME, SUMMARY_FRAME, EXECUTABLE_FRAME, STRING_INDEX_FRAME)

private val EMPTY_PAYLOAD: WireBytes = WireBytes.of(ByteArray(0))

/** Whether [grammar], run over the content record and an empty payload, stops at a code of a newer registry version. */
private fun contentUnknown(grammar: () -> Unit): Boolean =
    try {
        grammar()
        false
    } catch (_: UnknownContentCode) {
        true
    } catch (_: WireError) {
        false
    }

/**
 * Whether a value of the content record decides a frame whose payload is refused for depth (P1 6.3a, SHALLOW FINDINGS;
 * P3 1.4 step 1): any failure of the content record of a `terms` frame, whose `id_base` is judged against [expectedBase],
 * the running term count of the segment, or an enumeration value of a registry version above the reader's in the content
 * of a row frame. Such a value stands before the refusal, and the payload is `verified`.
 */
internal fun contentPrecedesPayload(frameType: ULong, content: WireBytes, versions: RegistryVersions, expectedBase: BigInteger): Boolean {
    val newer = versions.registry > versions.reader
    return when (frameType) {
        1uL ->
            try {
                // A count past the range of a uint differs from every `id_base` the record can state.
                if (expectedBase.bitLength() > ULong.SIZE_BITS) return true
                termsRecord(content, expectedBase.toLong().toULong(), newer)
                false
            } catch (_: WireError) {
                true
            } catch (_: UnknownContentCode) {
                true
            }
        in 2uL..5uL -> contentUnknown { decodeRows(frameType.toInt(), content, EMPTY_PAYLOAD, RowOptions(newer)) }
        else -> false
    }
}

/** Decode a single frame into bounded chunks and verify the exact admitted output length, including EOF. */
private fun decompressExactly(payload: WireBytes, headerSize: Int, length: ULong): ByteString? {
    if (!singleFrame(payload, headerSize)) return null
    return try {
        ZstdInputStream(WireInputStream(payload)).use { input ->
            val parts = ArrayList<ByteArray>()
            var block = ByteArray(minOf(length, 65536uL).toInt())
            var left = length
            while (left != 0uL) {
                val count = minOf(left, block.size.toULong()).toInt()
                if (input.readNBytes(block, 0, count) != count) return null
                val previous = parts.lastOrNull()
                when {
                    count < block.size -> parts.add(block.copyOf(count))
                    previous != null && previous.contentEquals(block) -> parts.add(previous)
                    else -> {
                        parts.add(block)
                        if (left > count.toULong()) block = ByteArray(block.size)
                    }
                }
                left -= count.toULong()
            }
            if (input.read() == -1) ByteString(WireBytes.of(parts)) else null
        }
    } catch (_: IOException) {
        null
    }
}

/** Delimits one block stream (no content checksum) that ends exactly at the end of `payload`. */
private fun singleFrame(payload: WireBytes, firstBlock: Int): Boolean {
    var offset = firstBlock.toLong()
    while (payload.size - offset >= 3) {
        val header = payload.octet(offset) or (payload.octet(offset + 1) shl 8) or (payload.octet(offset + 2) shl 16)
        val kind = (header ushr 1) and 3
        if (kind == 3) return false
        val size = if (kind == 1) 1 else header ushr 3
        offset += 3
        if (size > payload.size - offset) return false
        offset += size
        if ((header and 1) != 0) return offset == payload.size
    }
    return false
}
