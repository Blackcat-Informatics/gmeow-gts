// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.NESTING_LIMIT
import ca.blackcatinformatics.gts.v2.cborPayloadTypes
import java.util.Arrays
import org.bouncycastle.crypto.digests.Blake3Digest
import org.bouncycastle.crypto.params.Blake3Parameters

/** Frame envelope, identity and stored bytes (P1 sections 3.1 to 3.3, 4.2 and 5.3). */

internal const val LAST_FRAME_TYPE_V1 = 16uL
private const val LAST_FRAME_TYPE = LAST_FRAME_TYPE_V1

/** The last frame type of registry version 2 (P8 3.1), which this reader implements. */
internal const val READER_LAST_FRAME_TYPE = 18uL

/** The `string_index` frame of registry version 3 (P2 9b, P5 4.6). */
internal const val STRING_INDEX_FRAME = 25uL

/** The `source_index` frame of registry version 3 (P2 9b, P5 4.7). */
internal const val SOURCE_INDEX_FRAME = 26uL

/** The `snapshot` frame of registry version 3 (P2 9b, P10 4.1). */
internal const val SNAPSHOT_FRAME = 19uL

/** The `certification` frame of registry version 3 (P2 9b, P11 1.1). */
internal const val CERTIFICATION_FRAME = 20uL

/** The `summary` frame of registry version 3 (P2 9b, P5 4.5). */
internal const val SUMMARY_FRAME = 22uL

/** The transparent `state_page` frame of registry version 3 (P2 9b, P12 3). */
internal const val STATE_PAGE_FRAME = 23uL

/** The `executable` frame of registry version 3 (P2 9b, P12 5). */
internal const val EXECUTABLE_FRAME = 24uL

/** Whether a frame type must carry plain storage (P1 3.2: `certification`, `state_page`, `executable`, `string_index`, `source_index`). */
private fun plainStorageOnly(type: ULong, known: ULong): Boolean =
    known >= type && (type == CERTIFICATION_FRAME || type == STATE_PAGE_FRAME || type == EXECUTABLE_FRAME || type == STRING_INDEX_FRAME || type == SOURCE_INDEX_FRAME)

/** The tag of `stored_reference` in `storage_form` (P1 3.1a). */
internal const val STORED_REFERENCE = 3uL

internal fun lastFrameType(version: ULong): ULong = when {
    version >= 3uL -> SOURCE_INDEX_FRAME
    version >= 2uL -> READER_LAST_FRAME_TYPE
    else -> LAST_FRAME_TYPE_V1
}

/** Whether a frame type may refer to an earlier payload of its segment (P1-40a). */
internal fun referenceEligible(frameType: ULong): Boolean = frameType in 1uL..11uL || frameType == PACK_TYPE

private const val CHUNK = 8uL
private const val PACK_TYPE = 13uL
private const val EXTERNAL = 12uL
const val COMMIT: ULong = 14uL
const val PARITY: ULong = 16uL
private const val DIGEST_SIZE = 32
private const val SIGNATURE_VALUE_CAP = 3373

/** The first envelope field violation in wire order. `sealedStorage`: the storage of a `sealed` frame, which P8 7.2 judges after its payload. */
class FrameError(reason: WireReason, offset: Long, val sealedStorage: Boolean = false) : WireError(reason, offset)

sealed interface Storage

data class CompressedStorage(val codec: ULong, val check: ByteString) : Storage

data class UnknownStorage(val tag: ULong, val encoded: ByteString) : Storage

/** `stored_reference`: the payload of the ordinary frame `target` of the same segment (P1 3.1a). */
data class ReferenceStorage(val target: ULong) : Storage

data class Signature(val algorithm: ULong, val keyId: ByteString, val value: ByteString)

/** The payload inputs of a frame, whether or not its envelope passed validation. `frameType` is null when it is no `uint`. */
data class PayloadFields(
    val content: ByteString,
    val decodedLength: ULong,
    val payloadDigest: ByteString,
    val storage: Storage?,
    val storedPayload: ByteString,
    val encodedSignaturesSize: Long,
    val frameType: ULong? = null,
)

data class Frame(
    val frameType: ULong,
    val critical: Boolean,
    val transparent: Boolean,
    val content: ByteString,
    val decodedLength: ULong,
    val payloadDigest: ByteString,
    val storage: Storage?,
    val storedPayload: ByteString,
    val identifier: ByteString,
    val signatures: List<Signature>,
    val encodedSignaturesSize: Long,
    val identityFields: ByteString,
    val nextOffset: Long,
) {
    /** Hashes the predecessor and the original bytes of identity elements. */
    fun computedIdentifier(predecessor: ByteArray): ByteArray = frameIdentifier(predecessor, identityFields.view)

    /** Checks a compressed frame's stored bytes when its storage tag is known. */
    fun checkStorage(): Boolean? = storageMatches(storage, storedPayload.view)

    /** Checks the length and digest of bytes already decoded by the caller. */
    fun checkDecodedPayload(decoded: ByteArray): Boolean =
        decoded.size.toULong() == decodedLength && payloadDigest(decoded).contentEquals(payloadDigest.bytes)

    fun payloadFields(): PayloadFields =
        PayloadFields(content, decodedLength, payloadDigest, storage, storedPayload, encodedSignaturesSize, frameType)
}

/** Hashes with BLAKE3 in `derive_key` mode under `context`; `feed` supplies the input and `length` the output size. */
fun blake3Derive(context: String, length: Int = DIGEST_SIZE, feed: (Blake3Digest) -> Unit): ByteArray {
    val digest = Blake3Digest(256)
    digest.init(Blake3Parameters.context(context.encodeToByteArray()))
    feed(digest)
    val out = ByteArray(DIGEST_SIZE)
    digest.doFinal(out, 0)
    return out.copyOf(length)
}

fun frameIdentifier(predecessor: ByteArray, fields: ByteArray): ByteArray = frameIdentifier(predecessor, WireBytes.of(fields))

fun frameIdentifier(predecessor: ByteArray, fields: WireBytes): ByteArray {
    require(predecessor.size == DIGEST_SIZE) { "frame predecessor must be a 32-byte digest" }
    return blake3Derive("gts2 frame") {
        it.update(byteArrayOf(0x87.toByte(), 0x58, 0x20), 0, 3)
        it.update(predecessor, 0, predecessor.size)
        fields.forEachChunk(0, fields.size, it::update)
    }
}

fun payloadDigest(decoded: ByteArray): ByteArray = blake3Derive("gts2 payload") { it.update(decoded, 0, decoded.size) }

fun storedCheck(codec: ULong, payload: ByteArray): ByteArray = storedCheckChunks(codec, sequenceOf(WireBytes.of(payload)))

fun storedCheckChunks(codec: ULong, chunks: Sequence<WireBytes>): ByteArray {
    val prefix = CborOut.encode(listOf(codec))
    return blake3Derive("gts2 stored", 16) {
        it.update(prefix, 0, prefix.size)
        for (chunk in chunks) chunk.forEachChunk(0, chunk.size, it::update)
    }
}

fun storageMatches(storage: Storage?, payload: WireBytes): Boolean? =
    if (storage is CompressedStorage) storedCheckChunks(storage.codec, sequenceOf(payload)).contentEquals(storage.check.bytes) else null

/**
 * Reads a registry code of the header's version (P1 2.7). A code above [last] that the reader knows from a
 * later registry version ([known]) is `forbidden_combination`; any other code above [last] is `unregistered_value`.
 */
private fun registryCode(decoder: Decoder, last: ULong, newer: Boolean, known: ULong? = null): ULong {
    val offset = decoder.offset
    val code = decoder.uint(minimum = 1uL, reason = WireReason.UNREGISTERED_VALUE)
    if (code > last && !newer) {
        if (known != null && code <= known) throw FrameError(WireReason.FORBIDDEN_COMBINATION, offset)
        throw FrameError(WireReason.UNREGISTERED_VALUE, offset)
    }
    return code
}

// u = uint, d = digest, m = optional media_type, n = qualified_name
// Types 17 (`keys`) and 18 (`sealed`) are registry version 2 records (P8 4.2, 6.1): a reader that implements that version shapes them too.
private val SHAPES = arrayOf("uu", "uu", "uu", "u", "u", "u", "d", "dm", "dumu", "duu", "num", "uu", "ud", "ud", "uuudd", "uu", "uud")

/** P1 section 3.2 checks the shape here and leaves values to the part that owns the type. */
internal fun checkContent(decoder: Decoder, frameType: ULong, known: ULong) {
    if (frameType == STRING_INDEX_FRAME && known >= frameType) {
        decoder.record(6)
        decoder.uint()
        optionShape(decoder) { decoder.uint() }
        decoder.record(2)
        val algorithm = decoder.uint()
        decoder.byteView(if (algorithm == 1uL) DIGEST_SIZE else null)
        decoder.uint()
        decoder.uint()
        decoder.uint()
        return
    }
    if (frameType == SOURCE_INDEX_FRAME && known >= frameType) {
        decoder.record(5)
        repeat(5) { decoder.uint() }
        return
    }
    if (frameType in SUMMARY_FRAME..EXECUTABLE_FRAME && known >= frameType) {
        when (frameType) {
            SUMMARY_FRAME -> {
                decoder.record(2)
                repeat(2) { decoder.uint() }
            }
            STATE_PAGE_FRAME -> {
                decoder.record(6)
                decoder.uint()
                decoder.bytes(DIGEST_SIZE)
                decoder.record(2)
                decoder.record(2)
                val algorithm = decoder.uint()
                decoder.byteView(if (algorithm == 1uL) DIGEST_SIZE else null)
                repeat(4) { decoder.uint() }
            }
            else -> {
                decoder.record(1)
                decoder.uint()
            }
        }
        return
    }
    if (frameType < 1uL || frameType > known || frameType > STRUCTURAL_INDEX) {
        decoder.closedItem()
        return
    }
    if (frameType == 1uL) {
        decoder.record(4)
        decoder.uint()
        var remaining = decoder.array()
        while (remaining > 0uL) {
            decoder.record(2)
            decoder.uint()
            decoder.uint()
            remaining -= 1uL
        }
        decoder.uint()
        decoder.uint()
        return
    }
    val shape = when (frameType) {
        19uL, 20uL -> ""
        STRUCTURAL_INDEX -> "ud"
        else -> SHAPES[(frameType - 2uL).toInt()]
    }
    decoder.record(shape.length)
    for (field in shape) {
        when (field) {
            'u' -> decoder.uint()
            'd' -> decoder.bytes(DIGEST_SIZE)
            'm' -> optionShape(decoder) { decoder.text() }
            else -> {
                decoder.record(2)
                val algorithm = decoder.uint()
                decoder.byteView(if (algorithm == 1uL) DIGEST_SIZE else null)
            }
        }
    }
}

/** The shape of an `option` whose present value [value] reads. */
private fun optionShape(decoder: Decoder, value: () -> Unit) {
    val start = decoder.offset
    val length = decoder.array()
    if (length == 0uL) throw FrameError(WireReason.WRONG_LENGTH, start)
    val tag = decoder.uint()
    if (tag == 1uL || tag == 2uL) {
        if (length != tag) throw FrameError(WireReason.WRONG_LENGTH, start)
        if (tag == 2uL) value()
    } else {
        // The content phase judges the tag. Its raw value participates in the link even when this reader does not recognize it.
        closeItems(decoder, length - 1uL)
    }
}

private fun closeItems(decoder: Decoder, count: ULong) {
    var remaining = count
    while (remaining > 0uL) {
        decoder.closedItem()
        remaining -= 1uL
    }
}

/**
 * Decodes `storage_form`. `reference` is whether the reader holds the tag `stored_reference`; a reader that does not
 * treats it as any tag above the registry (P1 2.7). `forbidden` is whether the segment is of an earlier version than that
 * tag, which is judged before the shape of the record (P1-40b).
 */
fun decodeStorage(decoder: Decoder, newer: Boolean, reference: Boolean = false, forbidden: Boolean = false): Storage? {
    val start = decoder.offset
    val size = decoder.array()
    if (size == 0uL) throw FrameError(WireReason.WRONG_LENGTH, start)
    val tagAt = decoder.offset
    val tag = decoder.uint(minimum = 1uL, reason = WireReason.UNREGISTERED_VALUE)
    if (tag == STORED_REFERENCE && reference) {
        if (forbidden) throw FrameError(WireReason.FORBIDDEN_COMBINATION, start)
        if (size != 2uL) throw FrameError(WireReason.WRONG_LENGTH, start)
        return ReferenceStorage(decoder.uint())
    }
    if (tag > 2uL && !newer) throw FrameError(WireReason.UNREGISTERED_VALUE, tagAt)
    if (tag > 2uL) {
        closeItems(decoder, size - 1uL)
        return UnknownStorage(tag, ByteString(decoder.data.slice(start, decoder.offset)))
    }
    if (size != (if (tag == 1uL) 1uL else 3uL)) throw FrameError(WireReason.WRONG_LENGTH, start)
    if (tag == 1uL) return null
    val codec = registryCode(decoder, 1uL, newer)
    val check = decoder.bytes(16)
    return CompressedStorage(codec, ByteString(check))
}

/**
 * The `storage_form` of a `sealed` frame by its shape alone (P8 7.2 step 1): no value of a tag or codec keeps its
 * payload from being checked.
 */
private fun sealedStorageShape(decoder: Decoder): Storage? {
    val start = decoder.offset
    val size = decoder.array()
    if (size == 0uL) throw FrameError(WireReason.WRONG_LENGTH, start)
    val tag = decoder.uint()
    val length = when (tag) {
        1uL -> 1uL
        2uL -> 3uL
        STORED_REFERENCE -> 2uL
        else -> size
    }
    if (size != length) throw FrameError(WireReason.WRONG_LENGTH, start)
    return when (tag) {
        1uL -> null
        2uL -> {
            val codec = decoder.uint()
            CompressedStorage(codec, ByteString(decoder.bytes(16)))
        }
        STORED_REFERENCE -> ReferenceStorage(decoder.uint())
        else -> {
            closeItems(decoder, size - 1uL)
            UnknownStorage(tag, ByteString(decoder.data.slice(start, decoder.offset)))
        }
    }
}

fun decodeSignatures(decoder: Decoder, newer: Boolean): List<Signature> {
    var previous = ByteArray(0)
    val signatures = ArrayList<Signature>()
    var remaining = decoder.array()
    while (remaining > 0uL) {
        remaining -= 1uL
        val start = decoder.offset
        decoder.record(3)
        val algorithm = decoder.uint(minimum = 2uL, maximum = if (newer) ULong.MAX_VALUE else 2uL, reason = WireReason.UNREGISTERED_VALUE)
        val keyId = decoder.bytes(DIGEST_SIZE)
        val value = decoder.byteView()
        // P6 section 1 keeps the original length head, then at most 3373 value octets.
        val keyEnd = decoder.offset - maxOf(0, value.size - SIGNATURE_VALUE_CAP)
        val orderKey = decoder.data.copyOfRange(start, keyEnd)
        if (Arrays.compareUnsigned(orderKey, previous) <= 0) throw FrameError(WireReason.UNORDERED_OR_REPEATED, start)
        previous = orderKey
        signatures.add(Signature(algorithm, ByteString(keyId), ByteString(value)))
    }
    return signatures
}

/** The first six envelope elements of a frame after its item kind: the identity field run. */
data class FrameIdentity(
    val frameType: ULong,
    val critical: Boolean,
    val transparent: Boolean,
    val content: ByteString,
    val decodedLengthOffset: Long,
    val decodedLength: ULong,
    val digest: ByteString,
)

/**
 * Reads the identity field run. P1 section 5.1 needs the typed shape even if a value rule fails; the
 * envelope decoder (`newer` not null) additionally checks registry membership and both flag values.
 */
fun decodeIdentity(decoder: Decoder, newer: Boolean?, known: ULong = READER_LAST_FRAME_TYPE, declared: ULong = LAST_FRAME_TYPE): FrameIdentity {
    val frameType = if (newer == null) decoder.uint() else registryCode(decoder, declared, newer, known)
    val checkFlags = newer != null && frameType <= minOf(declared, known)
    var offset = decoder.offset
    val critical = decoder.boolean()
    if (checkFlags && critical != (frameType < COMMIT || frameType == SEALED_FRAME)) throw FrameError(WireReason.FORBIDDEN_COMBINATION, offset)
    offset = decoder.offset
    val transparent = decoder.boolean()
    if (checkFlags && transparent != (frameType == PARITY || (frameType == STATE_PAGE_FRAME && known >= frameType))) throw FrameError(WireReason.FORBIDDEN_COMBINATION, offset)

    offset = decoder.offset
    checkContent(decoder, frameType, known)
    val content = decoder.data.slice(offset, decoder.offset)

    val decodedLengthOffset = decoder.offset
    val decodedLength = decoder.uint()
    val digest = decoder.bytes(DIGEST_SIZE)
    return FrameIdentity(frameType, critical, transparent, ByteString(content), decodedLengthOffset, decodedLength, ByteString(digest))
}

/**
 * Decodes one BLAKE3 frame envelope for a reader of `registryVersion`. Field errors identify where
 * envelope parsing failed. The file reader owns recovery, payload decoding and capacity, signature
 * verification, and the interpretation of content after the link check. Versions 1 through 3 are accepted.
 */
fun decodeFrame(data: ByteArray, offset: Int = 0, registryVersion: ULong = 1uL): Frame =
    decodeFrame(WireBytes.of(data), offset.toLong(), registryVersion)

fun decodeFrame(data: WireBytes, offset: Long = 0, registryVersion: ULong = 1uL): Frame {
    require(registryVersion in 1uL..3uL) { "Expected a registry version from 1 through 3" }
    itemEnd(data, offset)
    return decodeFrameAt(data, offset, registryVersion, maxOf(DEFAULT_READER_REGISTRY, registryVersion))
}

fun decodeFrameAt(data: WireBytes, offset: Long, registry: ULong, reader: ULong = DEFAULT_READER_REGISTRY): Frame =
    decodeFrameAt(data, offset, registry, reader, partRules = true)

/** As above; without `partRules` the `decoded_length` rules of the parts that define a type are not judged (P1 6.7). */
internal fun decodeFrameAt(data: WireBytes, offset: Long, registry: ULong, reader: ULong, partRules: Boolean): Frame {
    val newer = registry > reader
    val decoder = Decoder(data, offset, ::FrameError)
    decoder.record(11)
    decoder.uint(minimum = 2uL, maximum = 2uL, reason = WireReason.UNREGISTERED_VALUE)
    val identityStart = decoder.offset
    val identity = decodeIdentity(decoder, newer, lastFrameType(reader), lastFrameType(registry))
    val identityFields = data.slice(identityStart, decoder.offset)

    var mark = decoder.offset
    val known = lastFrameType(reader)
    val storage = decodeStorage(decoder, newer, reference = known >= STRING_INDEX_FRAME, forbidden = registry < 3uL)
    if (storage is ReferenceStorage && (!referenceEligible(identity.frameType) || identity.decodedLength == 0uL)) {
        throw FrameError(WireReason.FORBIDDEN_COMBINATION, mark, identity.frameType == SEALED_FRAME)
    }
    // P1 3.3: above the reader's version an unknown storage tag is no field failure, on every type but parity.
    if (storage != null &&
        (
            identity.frameType == PARITY ||
                (storage !is UnknownStorage && plainStorageOnly(identity.frameType, known)) ||
                (storage is CompressedStorage && identity.decodedLength == 0uL)
            )
    ) {
        throw FrameError(WireReason.FORBIDDEN_COMBINATION, mark)
    }
    val payloadAt = decoder.offset
    val payload = decoder.byteView()
    if (storage is ReferenceStorage && payload.size != 0L) throw FrameError(WireReason.FORBIDDEN_COMBINATION, payloadAt)
    val identifier = decoder.bytes(DIGEST_SIZE)
    mark = decoder.offset
    val signatures = decodeSignatures(decoder, newer)
    if ((identity.frameType == PARITY || (identity.frameType == CERTIFICATION_FRAME && known >= CERTIFICATION_FRAME) ||
            (identity.frameType == STATE_PAGE_FRAME && known >= STATE_PAGE_FRAME)) && signatures.isNotEmpty()
    ) throw FrameError(WireReason.FORBIDDEN_COMBINATION, mark)
    if (partRules &&
        (
            ((identity.frameType == COMMIT || identity.frameType == EXTERNAL) && identity.decodedLength != 0uL) ||
                (identity.frameType == CHUNK && identity.decodedLength == 0uL)
            )
    ) {
        throw FrameError(WireReason.OUT_OF_RANGE, identity.decodedLengthOffset)
    }
    return Frame(
        identity.frameType,
        identity.critical,
        identity.transparent,
        identity.content,
        identity.decodedLength,
        identity.digest,
        storage,
        ByteString(payload),
        ByteString(identifier),
        signatures,
        decoder.offset - mark,
        ByteString(identityFields),
        decoder.offset,
    )
}

/** Finds the ten remaining fields of a frame and its exclusive end: eleven offsets. */
fun frameFieldOffsets(data: WireBytes, offset: Long): List<Long> {
    val starts = ArrayList<Long>()
    starts.add(offset + 2)
    repeat(10) { starts.add(itemEnd(data, starts.last())) }
    return starts
}

/** The type of a frame whose envelope failed, or null when it is no deterministic `uint`. */
internal fun rawFrameType(data: WireBytes, starts: List<Long>): ULong? =
    try {
        Decoder(data, starts[0], ::FrameError).uint()
    } catch (_: FrameError) {
        null
    }

/** Reads the payload inputs independently of earlier envelope errors; the second value is the stored check when known. */
fun readPayloadFields(data: WireBytes, starts: List<Long>, newer: Boolean, reference: Boolean = false): Pair<PayloadFields?, Boolean?> =
    readPayloadFields(data, starts, newer, reference, sealed = false)

internal fun readPayloadFields(data: WireBytes, starts: List<Long>, newer: Boolean, reference: Boolean, sealed: Boolean): Pair<PayloadFields?, Boolean?> {
    val decoded = Decoder(data, starts[4], ::FrameError)
    val stored = Decoder(data, starts[6], ::FrameError)
    val storage =
        try {
            if (sealed) sealedStorageShape(stored) else decodeStorage(stored, newer, reference)
        } catch (_: FrameError) {
            return Pair(null, null)
        }
    val payload =
        try {
            stored.byteView()
        } catch (_: FrameError) {
            var storedMatches: Boolean? = null
            if (storage is CompressedStorage && data.octet(starts[7]) ushr 5 == 2) {
                storedMatches = storedCheckChunks(storage.codec, byteStringChunks(data, starts[7])).contentEquals(storage.check.bytes)
            }
            return Pair(null, storedMatches)
        }
    val length: ULong
    val digest: ByteArray
    try {
        length = decoded.uint()
        digest = decoded.bytes(DIGEST_SIZE)
    } catch (_: FrameError) {
        return Pair(null, storageMatches(storage, payload))
    }
    val fields =
        PayloadFields(
            ByteString(data.slice(starts[3], starts[4])),
            length,
            ByteString(digest),
            storage,
            ByteString(payload),
            starts[10] - starts[9],
            rawFrameType(data, starts),
        )
    return Pair(fields, null)
}

/**
 * Encodes an unsigned, uncompressed registry version 1 frame envelope. Supply the content record and
 * decoded payload defined by the frame type. The caller handles the frame's semantic and
 * segment-level constraints.
 */
fun encodePlainFrame(predecessor: ByteArray, frameType: ULong, content: List<Any?>, payload: ByteArray): ByteArray =
    encodeFrame(predecessor, frameType, content, payload).first

/**
 * Encodes a frame and returns the encoding with its identifier; `compressor` chooses compressed storage where it pays. Throws
 * [IllegalArgumentException] where the frame or its CBOR payload holds an item deeper than [NESTING_LIMIT] (P1-120).
 */
fun encodeFrame(
    predecessor: ByteArray,
    frameType: ULong,
    content: List<Any?>,
    payload: ByteArray,
    compressor: ZstdCompressor? = null,
): Pair<ByteArray, ByteArray> {
    require(frameType in 1uL..LAST_FRAME_TYPE) { "frame type must be assigned in registry version 1" }
    require(frameType !in cborPayloadTypes || nestingRefusal(WireBytes.of(payload)) == null) { "the payload nests deeper than $NESTING_LIMIT items" }
    val fields =
        listOf(frameType, frameType < COMMIT, frameType == PARITY, content, payload.size, payloadDigest(payload))
            .map { CborOut.encode(it) }
            .reduce { left, right -> left + right }
    val identifier = frameIdentifier(predecessor, fields)
    val stored = if (compressor != null && frameType != PARITY) compressedPayload(payload, compressor) else null
    val storage =
        if (stored == null) {
            byteArrayOf(0x81.toByte(), 0x01)
        } else {
            CborOut.encode(listOf(2, ZSTD_CODEC, storedCheck(ZSTD_CODEC, stored)))
        }
    val encoded =
        byteArrayOf(0x8b.toByte(), 0x02) + fields + storage + CborOut.encode(stored ?: payload) + CborOut.encode(identifier) +
            byteArrayOf(0x80.toByte())
    require(nestingRefusal(WireBytes.of(encoded)) == null) { "the content record nests deeper than $NESTING_LIMIT items" }
    decodeFrame(WireBytes.of(encoded))
    return Pair(encoded, identifier)
}
