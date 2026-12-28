// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.WireInputStream
import ca.blackcatinformatics.gts.v2.CborField
import ca.blackcatinformatics.gts.v2.NESTING_REFUSED_DEPTH
import ca.blackcatinformatics.gts.v2.RegistryVersions
import ca.blackcatinformatics.gts.v2.NESTING_LIMIT
import ca.blackcatinformatics.gts.v2.cborPayloadTypes
import ca.blackcatinformatics.gts.v2.firstTypedFailure
import com.github.luben.zstd.ZstdInputStream
import java.io.IOException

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
 * `codec` the codec or storage tag of an unknown codec: the subject of its finding.
 */
data class PayloadCheck(
    val state: PayloadState,
    val storedMatches: Boolean?,
    val reason: PayloadReason? = null,
    val count: ULong? = null,
    val decoded: ByteString? = null,
    val codec: ULong? = null,
    /** The reason is that of the target of a `stored_reference`, whose finding names the refusal (P1-40c). */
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
     * Checks a frame whose payload fields have passed envelope validation. `scope` is the budget of the limits of an
     * honoured `hostile` mark over the frames of the scope of the frame (P7 2.1), or null.
     */
    fun check(frame: Frame, scope: PayloadBudget? = null): PayloadCheck = prepare(frame, scope)()

    /**
     * Admits a frame against the capacity now and returns the decoding of its payload. `target` looks up the payload of
     * the frame that a `stored_reference` names, when the frame has one (P1 3.1a).
     */
    internal fun prepare(
        frame: Frame,
        scope: PayloadBudget?,
        target: (() -> ReferenceTarget)? = null,
        sealed: Boolean = frame.frameType == SEALED_FRAME,
    ): () -> PayloadCheck = prepareFields(frame.payloadFields(), frame.checkStorage(), sealed, scope, target)

    /** Requires a matching stored check before charging a repair's payload. */
    fun recheck(frame: Frame, sealed: Boolean = frame.frameType == SEALED_FRAME): Boolean {
        val stored = frame.checkStorage()
        if (frame.storage != null && stored != true) return false
        val checked = prepareFields(frame.payloadFields(), stored, sealed, null)()
        return checked.state == PayloadState.VERIFIED || (frame.storage is CompressedStorage && checked.state == PayloadState.UNCHECKED)
    }

    internal fun prepareInvalidEnvelope(
        data: WireBytes,
        starts: List<Long>,
        newer: Boolean,
        scope: PayloadBudget?,
        storage: StorageRules = StorageRules(),
    ): () -> PayloadCheck {
        val (fields, stored) = readPayloadFields(data, starts, newer, storage.reference, storage.sealed)
        if (fields == null) return { PayloadCheck(PayloadState.DAMAGED, stored) }
        // P8 7.2 step 1, before P1 5.4 step 0: the length and digest of the payload bytes of a sealed frame, whatever its storage holds.
        if (storage.sealed) {
            // P1 5.3: a codec outside the grammar of the segment's version has no stored check.
            val checked = fields.storage.takeIf { newer || it !is CompressedStorage || it.codec == ZSTD_CODEC }
            return prepareFields(fields.copy(storage = null), storageMatches(checked, fields.storedPayload.view), false, scope)
        }
        // P1 5.4 step 0: of the rules of a reference only those of P1-40b damage its payload; another fault of the envelope does not.
        val reference = fields.storage
        if (reference is ReferenceStorage) {
            val lookup = storage.lookup
            if (lookup == null || fields.decodedLength == 0uL || fields.storedPayload.view.size != 0L) {
                return { PayloadCheck(PayloadState.DAMAGED, null) }
            }
            return prepareFields(fields, null, false, scope, lookup(reference.target))
        }
        // P1 5.4 step 0: the stored check stands and nothing is decoded.
        if (storage.plainOnly && fields.storage is CompressedStorage) {
            val matches = storageMatches(fields.storage, fields.storedPayload.view)
            return { PayloadCheck(PayloadState.DAMAGED, matches) }
        }
        val check = prepareFields(fields, storageMatches(fields.storage, fields.storedPayload.view), false, scope)
        return {
            val result = check()
            if (result.reason == PayloadReason.CODEC_CONSTRAINT) PayloadCheck(result.state, result.storedMatches) else result
        }
    }

    fun checkInvalidEnvelope(data: WireBytes, starts: List<Long>, newer: Boolean, scope: PayloadBudget? = null, reference: Boolean = false): PayloadCheck =
        prepareInvalidEnvelope(data, starts, newer, scope, StorageRules(reference))()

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
    fun checkFields(frame: PayloadFields, stored: Boolean?, whole: Frame? = null, scope: PayloadBudget? = null): PayloadCheck =
        prepareFields(frame, stored, whole?.frameType == SEALED_FRAME, scope)()

    private fun prepareFields(
        frame: PayloadFields,
        stored: Boolean?,
        sealed: Boolean,
        scope: PayloadBudget?,
        target: (() -> ReferenceTarget)? = null,
    ): () -> PayloadCheck {
        val refused = admit(frame, stored) ?: scope?.admit(frame, stored)
        if (refused != null) return { refused }
        return { verifyFields(frame, stored, sealed, target) }
    }

    private fun verifyFields(frame: PayloadFields, stored: Boolean?, sealed: Boolean, target: (() -> ReferenceTarget)? = null): PayloadCheck {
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
        } else if (storage == null || sealed) {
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
        return PayloadCheck(PayloadState.VERIFIED, stored, decoded = decoded)
    }
}

/**
 * How the storage of a refused envelope is read: whether the reader holds `stored_reference`, whether the type is an
 * index of types 25 or 26, which allow `stored_plain` alone, and whether it is a `sealed` frame. `lookup` finds the
 * target of a `stored_reference`; it is null when P1-40b allows the frame none.
 */
internal class StorageRules(
    val reference: Boolean = false,
    val plainOnly: Boolean = false,
    val sealed: Boolean = false,
    val lookup: ((ULong) -> () -> ReferenceTarget)? = null,
)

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

/**
 * Whether the decoded payload of a frame is refused for its depth: it holds an item deeper than the nesting limit and
 * no typed failure is decided before that item (P1 6.3a, SHALLOW FINDINGS). A null [frameType] is a member index.
 */
internal fun depthRefused(frameType: ULong?, payload: WireBytes, content: WireBytes, versions: RegistryVersions): Boolean {
    if (frameType != null && frameType != SNAPSHOT_FRAME && frameType !in cborPayloadTypes) return false
    val refusal = depthRefusalOf(payload) ?: return false
    val shallow = payload.slice(0, refusal)
    return try {
        when (frameType) {
            null -> {
                readMemberEntries(Decoder(shallow, 0))
                true
            }
            SNAPSHOT_FRAME -> {
                checkSnapshotPayload(shallow)
                true
            }
            // The typed walk takes one array; a prefix that no array holds is not walked.
            else -> refusal > Int.MAX_VALUE || typedFailure(frameType, shallow.toByteArray(), content.toByteArray(), versions) == null
        }
    } catch (error: WireError) {
        error.offset >= refusal
    }
}

/** The offset of the first item of a payload deeper than the nesting limit, or null. The walk allocates nothing by size. */
private fun depthRefusalOf(payload: WireBytes): Long? {
    var offset = 0L
    while (offset < payload.size) {
        offset =
            try {
                itemEnd(payload, offset, payload.size, NESTING_LIMIT)
            } catch (error: ItemFramingError) {
                return error.examinedEnd.takeIf { error.reason == FramingReason.NESTING_DEPTH }
            }
    }
    return null
}

private fun typedFailure(frameType: ULong, shallow: ByteArray, content: ByteArray, versions: RegistryVersions) =
    firstTypedFailure(frameType, CborField(shallow, 0, shallow.size), versions, CborField(content, 0, content.size))

/** The payload check of a clear frame after the nesting limit: a refused payload is `unchecked` and gives nothing. */
internal fun depthJudged(check: PayloadCheck, frame: Frame, registry: ULong, reader: ULong): PayloadCheck {
    val decoded = check.decoded
    if (check.state != PayloadState.VERIFIED || decoded == null) return check
    // A type that the reader does not hold for the segment is an unknown type and nothing else (P1 2.7).
    if (frame.frameType > lastFrameType(minOf(registry, reader))) return check
    if (!depthRefused(frame.frameType, decoded.view, frame.content.view, RegistryVersions(registry, reader))) return check
    return PayloadCheck(PayloadState.UNCHECKED, check.storedMatches, PayloadReason.NESTING_DEPTH, NESTING_REFUSED_DEPTH.toULong())
}
