// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.FramingException
import ca.blackcatinformatics.gts.v2.NESTING_LIMIT
import ca.blackcatinformatics.gts.v2.NESTING_REFUSED_DEPTH
import ca.blackcatinformatics.gts.v2.RegistryVersions
import ca.blackcatinformatics.gts.v2.StopReason
import ca.blackcatinformatics.gts.v2.itemEnd
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.modes.GCMSIVBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/*
 * Sealed frames of registry version 2: the sealing input, the keys and the opening.
 *
 * A reader holds a [SealingInput] (P8 4.4). It validates the input under the tag-9 schedule of P7 2.2 before it
 * reads the file, applies the `keys` frames of each segment (P8 4.2, 4.3, 9.3), resolves the segment key of each
 * key entry (P8 9.4, tag 1) and opens each sealed frame by the steps of P8 7.2 (tag 2 before the decryption).
 * An opened frame is returned as its inner frame (P8 6.7), which the content fold judges as a clear frame of
 * its type.
 *
 * A sealed frame that is not opened gives an opaque reason. The findings of P8 3.4 that the opening produces
 * (`segment_key_not_held`, `unwrap_failed`, `key_conflict`, `seal_failed`, `exceeds_capacity` with
 * `failed_openings`, and the inner payload findings of 7.2 step 9) are returned in [OpenedSegment.findings].
 * Not implemented, and so refused rather than folded: an inner payload with a codec other than `zstd` (it is
 * `unknown_codec`); the inner type `snapshot` (11) is `unregistered_value`. A sealed member index (inner type 10)
 * is judged for P8-43 here ([MemberIndex]) and for its layout and claims after the fold by [judgeMemberIndexes].
 *
 * The generic CBOR decoding of this module mirrors `cbor2.loads` and `cbor2.dumps(canonical=True)` of the
 * Python reference for the values a sealed frame can hold: integers (the bignum tags 2 and 3 included), byte
 * strings, text strings, arrays, maps, floats and simple values. A semantic tag other than the bignum tags is
 * kept as an opaque value that re-encodes as itself, and the self-describe tag 55799 re-encodes without it.
 */

/** The reason a sealed frame did not open (the opaque reason of P7). */
enum class SealedReason {
    MALFORMED,
    DAMAGED,
    MISSING_KEY,
    EXCEEDS_CAPACITY,
    UNKNOWN_CODEC,
    /** An inner type that the reader does not hold, in a newer segment: it stops the fold (P8-33). */
    UNSUPPORTED_CRITICAL,
    ;

    val text: String get() = name.lowercase()
}

/** The subject kind of a codec (P2 `subject_kind` tag 1), the subject of `unknown_codec`. */
const val SUBJECT_KIND_CODEC = 1uL
const val KEYS_FRAME = 17uL
const val SEALED_FRAME = 18uL

// The frame type of each `sealed_inner_type` that this reader folds (P8 3.2, P1 3.1). Inner types 1 to 7 are
// frame types of the same number; `external` (8) is frame type 12 and `pack` (9) is frame type 13.
private val INNER_FRAME_TYPES: Map<ULong, ULong> =
    mapOf(1uL to 1uL, 2uL to 2uL, 3uL to 3uL, 4uL to 4uL, 5uL to 5uL, 6uL to 6uL, 7uL to 7uL, 8uL to 12uL, 9uL to 13uL)
private const val EXTERNAL_INNER = 8uL
private const val SEALED_MEMBERS = 10uL
private const val SNAPSHOT_INNER = 11uL
private const val AES256_GCM_SIV = 1
private const val HPKE_BASE_XWING = 1uL
private const val SEAL_PURPOSE_AEAD = 1
private const val SEAL_PURPOSE_COMMIT = 2
private const val MAX_KEY_CONTEXT = 64
private const val MAX_FAILED_OPENINGS = 1 shl 10
private const val MAX_SEALED_PAYLOAD = (1 shl 27) + 16
private const val MIN_SEALED_PAYLOAD = 17
private const val WRAP_ENCAPSULATION = 1120
private const val WRAP_WRAPPED = 48
private const val SEED = 32
private const val DIGEST = 32
private const val HPKE_NONCE = 12
private const val GCM_TAG_BITS = 128
private const val SIV_NONCE = 12
private const val MAC_BITS = 128
// The loader counts its root as depth 0, so the last admitted depth is one below the nesting limit (P1 6.3a).
private const val MAX_CBOR_DEPTH = NESTING_LIMIT - 1
private val SUITE_ID = byteArrayOf(0x48, 0x50, 0x4b, 0x45, 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02)
private val HPKE_V1 = "HPKE-v1".encodeToByteArray()
private val TWO_64: BigInteger = BigInteger.ONE.shiftLeft(64)

/** The sealing input is not valid (P8 4.4); the read ends before the file is read. */
class SealingInputRefused(val reason: String, val index: Int) : RuntimeException("sealing input refused: $reason at entry $index")

private fun checkBytes32(value: ByteString) {
    require(value.bytes.size == DIGEST) { "a key identifier is 32 bytes" }
}

/** A segment key that the reader holds for one key identifier (P8 4.4). */
data class SegmentKey(val keyId: ByteString, val segmentKey: ByteString) {
    init {
        checkBytes32(keyId)
        checkBytes32(segmentKey)
    }
}

/** A recipient decapsulation key that the reader holds in its seed form (P8 4.4, 9.1). */
data class RecipientKey(val suite: ULong, val recipientKeyId: ByteString, val seed: ByteString) {
    init {
        checkBytes32(recipientKeyId)
        require(seed.bytes.size == SEED) { "a recipient seed is 32 bytes" }
    }
}

/** The reader's own key input for sealing (P8 4.4). */
data class SealingInput(val segmentKeys: List<SegmentKey> = emptyList(), val recipientKeys: List<RecipientKey> = emptyList())

/** Returns the length of a deterministic CBOR head that carries `argument`. */
private fun headLength(argument: ULong): Int =
    when {
        argument < 24uL -> 1
        argument < 256uL -> 2
        argument < 65536uL -> 3
        argument < 4294967296uL -> 5
        else -> 9
    }

private fun headLength(argument: Int): Int = headLength(argument.toULong())

/** The length of the deterministic encoding `[key_id, segment_key]` (P7 2.2). */
private fun segmentLength(entry: SegmentKey): Int {
    val id = entry.keyId.bytes.size
    val key = entry.segmentKey.bytes.size
    return 1 + headLength(id) + id + headLength(key) + key
}

/** The length of the deterministic encoding `[suite, recipient_key_id, seed]`. */
private fun recipientLength(entry: RecipientKey): Int {
    val id = entry.recipientKeyId.bytes.size
    val seed = entry.seed.bytes.size
    return 1 + headLength(entry.suite) + headLength(id) + id + headLength(seed) + seed
}

/** The tag-9 debits of the key inputs, charged to the budget of the read. */
private class SealedSchedule(private val budget: WorkBudget?) {
    fun debit(item: String, units: Long) {
        budget?.debit(CRYPTOGRAPHIC, KEY_INPUT_VALIDATION, item, units)
    }
}

/**
 * Takes a caller list entry by entry, debiting each before it is inspected. The scan charge of entry `i` is
 * `1 + ceil(k_i / 8)`, `k_i` the length of its deterministic encoding; after the scan the list is debited its
 * ordering, `R(m)` times the sum of the scan charges (P7 2.2).
 */
private fun <Entry> scan(
    entries: Iterable<Entry>, schedule: SealedSchedule, length: (Entry) -> Int, snapshot: (Entry) -> Entry,
): List<Entry> {
    val taken = ArrayList<Entry>()
    var total = 0L
    for (entry in entries) {
        val charge = 1 + blocks(length(entry).toLong())
        schedule.debit("key_scan", charge)
        total += charge
        taken.add(snapshot(entry))
    }
    schedule.debit("key_order", rounds(taken.size.toLong()) * total)
    return taken
}

/** Expands a 32-byte X-Wing seed into its decapsulation key (ML-KEM-768 from 64 bytes, X25519 from the last 32). */
private fun xwingKey(seed: ByteArray): XWingPrivateKeyParameters = XWingPrivateKeyParameters(seed)

/** Returns the 1,216-byte X-Wing encapsulation key of a seed: the ML-KEM-768 key then the X25519 key. */
fun xwingPublicKey(seed: ByteArray): ByteArray = xwingKey(seed).publicKeyParameters.encoded

/** Returns `H_ctx(recipient_key_id, E([suite, public_key]))` of the seed's public key. */
fun recipientIdentifier(suite: ULong, seed: ByteArray): ByteArray {
    val preimage = CborOut.encode(listOf(suite, xwingPublicKey(seed)))
    return blake3Derive("gts2 recipient key id") { it.update(preimage, 0, preimage.size) }
}

/** The segment keys and recipient keys of a valid sealing input, by identifier. */
data class ValidatedSealing(
    val segmentKeys: Map<ByteString, ByteString> = emptyMap(),
    val recipientSeeds: Map<Pair<ULong, ByteString>, ByteString> = emptyMap(),
)

/**
 * Judges the sealing input (P8 4.4) under the tag-9 schedule (P7 2.2). Each list is scanned and ordered under
 * its debits; each recipient key is derived only after its debit. Throws [SealingInputRefused] at the first
 * invalid entry, in the order of P8 4.4, and [BudgetExhausted] at the first debit the credit cannot cover.
 */
fun validateSealingInput(sealing: SealingInput, budget: WorkBudget?): ValidatedSealing {
    val schedule = SealedSchedule(budget)
    val segments = scan(sealing.segmentKeys, schedule, ::segmentLength) {
        SegmentKey(ByteString(it.keyId.bytes.copyOf()), ByteString(it.segmentKey.bytes.copyOf()))
    }
    val seenKeys = HashSet<ByteString>()
    for ((index, segment) in segments.withIndex()) {
        if (!seenKeys.add(segment.keyId)) throw SealingInputRefused("duplicate_segment_key", index)
    }
    val recipients = scan(sealing.recipientKeys, schedule, ::recipientLength) {
        RecipientKey(it.suite, ByteString(it.recipientKeyId.bytes.copyOf()), ByteString(it.seed.bytes.copyOf()))
    }
    val segmentKeys = LinkedHashMap<ByteString, ByteString>()
    for (segment in segments) segmentKeys[segment.keyId] = segment.segmentKey
    val seeds = LinkedHashMap<Pair<ULong, ByteString>, ByteString>()
    val seenPairs = HashSet<Pair<ULong, ByteString>>()
    for ((index, recipient) in recipients.withIndex()) {
        val pair = Pair(recipient.suite, recipient.recipientKeyId)
        if (!seenPairs.add(pair)) throw SealingInputRefused("duplicate_recipient_key", index)
        if (recipient.suite != HPKE_BASE_XWING) throw SealingInputRefused("recipient_key_mismatch", index)
        schedule.debit("recipient_key", primitiveCharge(RECIPIENT_KEY_CHARGE, recipient.seed.bytes.size.toLong()))
        val derived = recipientIdentifier(recipient.suite, recipient.seed.bytes)
        if (!derived.contentEquals(recipient.recipientKeyId.bytes)) throw SealingInputRefused("recipient_key_mismatch", index)
        seeds[pair] = recipient.seed
    }
    return ValidatedSealing(segmentKeys, seeds)
}

/** A recipient entry that the keys frame admits (P8 9.3). */
data class AdmittedRecipient(val suite: ULong, val recipientKeyId: ByteString, val target: ByteString, val encapsulation: ByteString, val wrapped: ByteString) {
    internal var sourceRow = 0
}

/** The one key entry a keys frame applies, with its admitted recipient entries. */
data class KeyEntry(val keyId: ByteString, val cipher: ULong, val context: ByteString, val recipients: List<AdmittedRecipient>)

/**
 * A finding of P8 3.4 (or of 7.2 step 9) that the opening of a segment produces. The fields are those of the
 * finding of P7 1.1 that the code and reason allow; a field that the code does not allow is null. `position` is
 * the frame that the finding is reported at, and `offset` and `length` are those of that frame's item. `subject`
 * is the typed subject (`subject_kind`, subject value) of a finding that states one.
 */
data class SealedFinding(
    val position: Int,
    val code: String,
    val reason: String? = null,
    val count: ULong? = null,
    val offset: Long? = null,
    val length: Long? = null,
    val subject: Pair<ULong, ULong>? = null,
)

/**
 * What the opening of one segment gives to the fold (P8 6.7, 7.2). `inner` is the inner frame of each sealed
 * frame that opened, keyed by the sealed frame's position; `appliedKeys` the positions of the keys frames that the
 * table applies and `refusedKeys` those that P8-59 refuses; `reasons` the opaque reason of each sealed frame that did not open; `findings` the findings in
 * the order that the steps produced them; `payloads` the payload check of each sealed frame whose opening changed
 * its payload state (P8 7.2 steps 6, 7 and 9), keyed by position (a frame not listed keeps its own); `members` each
 * sealed member index that opened (P8 8.3), keyed by position, null when its content or payload fails P8-43 so that
 * its layout is not judged; `openedTypes` the inner type of each sealed frame whose steps 8 and 9 passed, which is
 * resolved whatever the depth of its payload or step 10 then decides (P8-62, P8 6.7).
 */
data class OpenedSegment(
    val inner: Map<Int, WireFrame> = emptyMap(),
    val appliedKeys: Set<Int> = emptySet(),
    val reasons: Map<Int, SealedReason> = emptyMap(),
    val findings: List<SealedFinding> = emptyList(),
    val payloads: Map<Int, PayloadCheck> = emptyMap(),
    val members: Map<Int, MemberIndex?> = emptyMap(),
    val refusedKeys: Set<Int> = emptySet(),
    /** The content of each opened `terms` frame refused for depth, whose well-formed runs still reserve their ids. */
    val reservations: Map<Int, WireBytes> = emptyMap(),
    val openedTypes: Map<Int, ULong> = emptyMap(),
)

/**
 * The read-wide inputs of the opening: the work budget, the validated sealing input, the failed openings counted
 * per segment key within one read (P8-37), the read's decoded total, charged by the inner payloads in reader
 * order (P1 5.4, step 1), and the decoded size limit that the payload check of an inner payload is judged against.
 */
class SealedRead(
    val budget: WorkBudget,
    val sealing: ValidatedSealing,
    val failedOpenings: MutableMap<ByteString, Int>,
    val payloadBudget: PayloadBudget,
    val decodedBytesPerFrame: ULong,
    val readerRegistry: ULong = DEFAULT_READER_REGISTRY,
) {
    internal var replay: ForwardReceipts? = null
    internal var innerDecoded = 0uL
        private set

    internal fun chargeInner(length: ULong): ULong? {
        innerDecoded += minOf(length, ULong.MAX_VALUE - innerDecoded)
        return payloadBudget.chargeDecoded(length)
    }
}

// ---------------------------------------------------------------- generic CBOR (cbor2 loads / canonical dumps)

private sealed interface SealedCv

private class SealedCvInt(val value: BigInteger) : SealedCv

private class SealedCvBytes(val value: WireBytes) : SealedCv

private class SealedCvArray(val items: List<SealedCv>, val starts: LongArray, val ends: LongArray) : SealedCv

/** Every other value: text, map, float, bool, null, simple, tagged. */
private data object SealedCvOther : SealedCv

/** A `cbor2.CBORError`: `truncated` is the `CBORDecodeEOF` subclass. */
private class SealedCborFailure(val truncated: Boolean) : RuntimeException(null, null, false, false)

private class SealedCvDecoded(val value: SealedCv, val end: Long, val canonical: Boolean)

// The tags that cbor2 decodes into Python objects (dates, decimals, sets, addresses and the like). Each is refused
// here as a decode error: such a value is never a field of a sealed frame, and an invalid one is an error in cbor2.
private val SEMANTIC_TAGS: Set<ULong> =
    setOf(0uL, 1uL, 4uL, 5uL, 25uL, 28uL, 29uL, 30uL, 35uL, 36uL, 37uL, 52uL, 54uL, 100uL, 256uL, 258uL, 260uL, 261uL, 1004uL, 43000uL)

private val SEALED_HEAD_MINIMUM = arrayOf(24uL, 256uL, 65536uL, 4294967296uL)

private class SealedCvReader(private val data: WireBytes) {
    private var pos = 0L
    private var canonical = true

    fun decode(): SealedCvDecoded {
        val value = item(0, true)
        return SealedCvDecoded(value, pos, canonical)
    }

    private fun next(): Int {
        if (pos >= data.size) throw SealedCborFailure(true)
        return data[pos++].toInt() and 0xff
    }

    private fun argument(additional: Int): ULong {
        if (additional < 24) return additional.toULong()
        if (additional > 27) throw SealedCborFailure(false)
        val width = 1 shl (additional - 24)
        if (data.size - pos < width) {
            pos = data.size
            throw SealedCborFailure(true)
        }
        var value = 0uL
        repeat(width) { value = (value shl 8) or next().toULong() }
        if (value < SEALED_HEAD_MINIMUM[additional - 24]) canonical = false
        return value
    }

    private fun take(length: ULong): WireBytes {
        if (length > (data.size - pos).toULong()) {
            pos = data.size
            throw SealedCborFailure(true)
        }
        val body = data.slice(pos, pos + length.toLong())
        pos += length.toLong()
        return body
    }

    private fun checkText(body: WireBytes) {
        if (validatedText(body) == null) throw SealedCborFailure(false)
    }

    /** Reads the body of a definite or indefinite string of `major` 2 or 3; a text string is checked as UTF-8. */
    private fun string(major: Int, additional: Int): WireBytes {
        if (additional != 31) {
            val body = take(argument(additional))
            if (major == 3) checkText(body)
            return body
        }
        canonical = false
        val whole = ArrayList<WireBytes>()
        while (true) {
            if (pos >= data.size) throw SealedCborFailure(true)
            val initial = data[pos].toInt() and 0xff
            pos++
            if (initial == 0xff) return WireBytes.join(whole)
            if (initial ushr 5 != major || (initial and 31) == 31) throw SealedCborFailure(false)
            val chunk = take(argument(initial and 31))
            if (major == 3) checkText(chunk)
            whole.add(chunk)
        }
    }

    private fun item(depth: Int, record: Boolean): SealedCv {
        if (depth > MAX_CBOR_DEPTH) throw SealedCborFailure(false)
        val initial = next()
        val major = initial ushr 5
        val additional = initial and 31
        return when (major) {
            0 -> SealedCvInt(unsigned(argument(additionalNotIndefinite(additional))))
            1 -> SealedCvInt(BigInteger.ONE.negate().subtract(unsigned(argument(additionalNotIndefinite(additional)))))
            2 -> SealedCvBytes(string(2, additional))
            3 -> {
                string(3, additional)
                SealedCvOther
            }
            4 -> array(additional, depth, record)
            5 -> {
                map(additional, depth)
                SealedCvOther
            }
            6 -> tagged(additionalNotIndefinite(additional), depth)
            else -> simple(additional)
        }
    }

    private fun additionalNotIndefinite(additional: Int): Int {
        if (additional == 31) throw SealedCborFailure(false)
        return additional
    }

    private fun unsigned(value: ULong): BigInteger = BigInteger(java.lang.Long.toUnsignedString(value.toLong()))

    private fun array(additional: Int, depth: Int, record: Boolean): SealedCv {
        val items = ArrayList<SealedCv>()
        val starts = ArrayList<Long>()
        val ends = ArrayList<Long>()
        if (additional == 31) {
            canonical = false
            while (true) {
                if (pos >= data.size) throw SealedCborFailure(true)
                if ((data[pos].toInt() and 0xff) == 0xff) {
                    pos++
                    break
                }
                if (record) starts.add(pos)
                items.add(item(depth + 1, false))
                if (record) ends.add(pos)
            }
        } else {
            var remaining = argument(additional)
            while (remaining > 0uL) {
                if (record) starts.add(pos)
                items.add(item(depth + 1, false))
                if (record) ends.add(pos)
                remaining -= 1uL
            }
        }
        return SealedCvArray(items, starts.toLongArray(), ends.toLongArray())
    }

    private fun map(additional: Int, depth: Int) {
        var previous: WireBytes? = null
        val definite = additional != 31
        var remaining = if (definite) argument(additional) else 0uL
        if (!definite) canonical = false
        while (true) {
            if (definite) {
                if (remaining == 0uL) return
                remaining -= 1uL
            } else {
                if (pos >= data.size) throw SealedCborFailure(true)
                if ((data[pos].toInt() and 0xff) == 0xff) {
                    pos++
                    return
                }
            }
            val keyStart = pos
            item(depth + 1, false)
            val key = data.slice(keyStart, pos)
            // Canonical order is by length then bytes; a repeated key collapses in Python and so is not canonical.
            val before = previous
            if (before != null && (key.size < before.size || (key.size == before.size && key.compareTo(before) <= 0))) {
                canonical = false
            }
            previous = key
            item(depth + 1, false)
        }
    }

    /** P8 integer fields are compared only with uints or bounded counts. */
    private fun magnitudeForField(octets: WireBytes): BigInteger {
        if (octets.size > ULong.SIZE_BYTES && octets[0] != 0.toByte()) return TWO_64
        var zeros = 0L
        var significant = false
        octets.forEachChunk(0, octets.size) { chunk, start, count ->
            if (!significant) {
                var i = start
                while (i < start + count && chunk[i] == 0.toByte()) i++
                zeros += i - start
                significant = i < start + count
            }
        }
        return if (octets.size - zeros > ULong.SIZE_BYTES) TWO_64 else BigInteger(1, octets.copyOfRange(zeros, octets.size))
    }

    private fun tagged(additional: Int, depth: Int): SealedCv {
        val tag = argument(additional)
        val inner = item(depth + 1, false)
        if (tag == 2uL || tag == 3uL) {
            if (inner !is SealedCvBytes) throw SealedCborFailure(false)
            val magnitude = magnitudeForField(inner.value)
            val value = if (tag == 2uL) magnitude else BigInteger.ONE.negate().subtract(magnitude)
            // Python re-encodes an integer below 2^64 in magnitude as a plain integer, and a bignum without leading zeros.
            if (magnitude < TWO_64 || inner.value[0].toInt() == 0) canonical = false
            return SealedCvInt(value)
        }
        if (tag == 55799uL) canonical = false
        if (tag in SEMANTIC_TAGS) throw SealedCborFailure(false)
        return SealedCvOther
    }

    private fun simple(additional: Int): SealedCv {
        when {
            additional < 24 -> return SealedCvOther
            additional == 24 -> if (next() < 32) throw SealedCborFailure(false)
            additional == 25 -> {
                val bits = (next() shl 8) or next()
                if ((bits and 0x7c00) == 0x7c00 && (bits and 0x3ff) != 0 && bits != 0x7e00) canonical = false
            }
            additional == 26 -> {
                var bits = 0
                repeat(4) { bits = (bits shl 8) or next() }
                val value = Float.fromBits(bits)
                if (value.isNaN() || value.isInfinite() || java.lang.Float.float16ToFloat(java.lang.Float.floatToFloat16(value)).toRawBits() == bits) canonical = false
            }
            additional == 27 -> {
                var bits = 0L
                repeat(8) { bits = (bits shl 8) or next().toLong() }
                val value = Double.fromBits(bits)
                if (value.isNaN() || value.isInfinite() || value.toFloat().toDouble().toRawBits() == bits) canonical = false
            }
            else -> throw SealedCborFailure(false)
        }
        return SealedCvOther
    }
}

/** The first item of `data` and where it ends; throws [SealedCborFailure] where `cbor2` raises a `CBORError`. */
private fun cborLoad(data: WireBytes): SealedCvDecoded = SealedCvReader(data).decode()

private fun isUint(value: SealedCv?): Boolean = value is SealedCvInt && value.value.signum() >= 0

private fun asInt(value: BigInteger): Int = if (value.bitLength() < Int.SIZE_BITS) value.toInt() else Int.MAX_VALUE

private fun asULong(value: BigInteger): ULong = if (value.bitLength() <= Long.SIZE_BITS) value.toLong().toULong() else UINT_MAX

// ---------------------------------------------------------------- the cryptography

private fun hmac(key: ByteArray, vararg parts: ByteArray): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    for (part in parts) mac.update(part)
    return mac.doFinal()
}

private val ZERO_KEY = ByteArray(DIGEST)

/** `HKDF-Extract` with the salt `0^32` and `HKDF-Expand` of one block (the output is 32 bytes or fewer). */
private fun hkdfExpandOne(prk: ByteArray, info: ByteArray, length: Int): ByteArray = hmac(prk, info, byteArrayOf(1)).copyOf(length)

private fun labeledExtract(salt: ByteArray, label: String, ikm: ByteArray): ByteArray =
    hmac(if (salt.isEmpty()) ZERO_KEY else salt, HPKE_V1, SUITE_ID, label.encodeToByteArray(), ikm)

private fun labeledExpand(prk: ByteArray, label: String, context: ByteArray, length: Int): ByteArray =
    hkdfExpandOne(prk, byteArrayOf((length shr 8).toByte(), length.toByte()) + HPKE_V1 + SUITE_ID + label.encodeToByteArray() + context, length)

/**
 * Opens one wrapped segment key by HPKE base mode with X-Wing, HKDF-SHA256 and AES-256-GCM (P8 9.1, 9.2) under
 * the recipient `seed`: the shared secret is X-Wing's decapsulation of `encapsulation`, the key schedule is that
 * of RFC 9180 sections 4 and 5.1 written out in P8 9.2. Returns null when the AEAD refuses the ciphertext.
 */
fun unwrapSegmentKey(seed: ByteArray, encapsulation: ByteArray, wrapped: ByteArray, info: ByteArray): ByteArray? {
    val shared = XWingKEMExtractor(xwingKey(seed)).extractSecret(encapsulation)
    val pskIdHash = labeledExtract(ByteArray(0), "psk_id_hash", ByteArray(0))
    val infoHash = labeledExtract(ByteArray(0), "info_hash", info)
    val context = byteArrayOf(0) + pskIdHash + infoHash
    val secret = labeledExtract(shared, "secret", ByteArray(0))
    val key = labeledExpand(secret, "key", context, DIGEST)
    val nonce = labeledExpand(secret, "base_nonce", context, HPKE_NONCE)
    return try {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, nonce))
        cipher.doFinal(wrapped)
    } catch (_: GeneralSecurityException) {
        null
    }
}

/** Returns `K_aead` and `K_commit` (P8 5): HKDF-SHA256 with salt `0^32`. */
fun deriveSealKeys(segmentKey: ByteArray): Pair<ByteArray, ByteArray> {
    val prk = hmac(ZERO_KEY, segmentKey)
    fun expand(purpose: Int): ByteArray = hkdfExpandOne(prk, CborOut.encode(listOf(AES256_GCM_SIV, purpose)), DIGEST)
    return Pair(expand(SEAL_PURPOSE_AEAD), expand(SEAL_PURPOSE_COMMIT))
}

/** Decrypts with AES-256-GCM-SIV; returns null when the tag does not verify. */
fun openGcmSiv(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, associated: ByteArray): ByteArray? {
    val cipher = GCMSIVBlockCipher(AESEngine.newInstance())
    cipher.init(false, AEADParameters(KeyParameter(key), MAC_BITS, nonce, associated))
    val out = ByteArray(cipher.getOutputSize(ciphertext.size))
    return try {
        val processed = cipher.processBytes(ciphertext, 0, ciphertext.size, out, 0)
        val total = processed + cipher.doFinal(out, processed)
        out.copyOf(total)
    } catch (_: InvalidCipherTextException) {
        null
    }
}

/** Returns `padme(n)` of P8 6.5. */
fun padme(length: Int): Int {
    if (length < 2) return length
    val exponent = 31 - Integer.numberOfLeadingZeros(length)
    val shift = exponent - (32 - Integer.numberOfLeadingZeros(exponent))
    val quantum = 1L shl shift
    return (((length + quantum - 1) / quantum) * quantum).toInt()
}

// ---------------------------------------------------------------- the keys frames

/** Returns the identifier of the segment's opener when it is readable, has a known hash and is read at registry version 2 (P8 7.2). */
private fun openerOf(segment: WireSegment, readerRegistry: ULong): ByteString? {
    val opener = segment.opener
    if (opener.value is WireError) return null
    val identifier = opener.identifier ?: return null
    val header = opener.header ?: return null
    return if (minOf(header.registryVersion, readerRegistry) < 2uL) null else identifier
}

/** Returns the `key_index` of a sealed frame, read from its envelope alone (P8 6.1). */
fun sealedKeyIndex(frame: WireFrame): Int? {
    val field = (frame.envelope as? Frame)?.content?.view ?: frame.failedContent
    if (frame.frameType != SEALED_FRAME || field == null) return null
    val content =
        try {
            cborLoad(field).value
        } catch (_: SealedCborFailure) {
            return null
        }
    if (content is SealedCvArray && content.items.isNotEmpty()) {
        val first = content.items[0]
        if (first is SealedCvInt) return if (first.value.signum() >= 0) asInt(first.value) else null
    }
    return null
}

/** The judgement of one `keys` frame (P8 4.2, 4.3, 9.3): the one refusal reason, or the entry it applies and its recipient reasons. */
private class KeysVerdict(val reason: String? = null, val entry: KeyEntry? = null, val recipientReasons: List<String> = emptyList())

private fun refused(reason: String): KeysVerdict = KeysVerdict(reason = reason)

/** One recipient entry as its five fields (P8 4.2). */
private class RecipientRow(val suite: ULong, val recipientKeyId: ByteArray, val target: ByteArray, val encapsulation: WireBytes, val wrapped: WireBytes)

/** Decodes the two counts of a `keys` frame (P8 4.2); the result is the counts, or the P1 reason as a string. */
private fun keysCounts(envelope: Frame): Any {
    val counts =
        try {
            cborLoad(envelope.content.view).value
        } catch (_: SealedCborFailure) {
            return "decode_failed"
        }
    if (!(counts is SealedCvArray && counts.items.size == 2)) return "wrong_type"
    if (!counts.items.all { isUint(it) }) return "wrong_type"
    return Pair((counts.items[0] as SealedCvInt).value, (counts.items[1] as SealedCvInt).value)
}

/** Whether a `cipher` or `suite` is a violation: zero, or unheld in a segment that is not `newer` than the reader (P8-59). */
private fun unregistered(code: ULong, held: ULong, newer: Boolean): Boolean = code == 0uL || (!newer && code != held)

/** Returns one recipient entry as its five fields, or the P1 reason of its first violation in the order of its bytes. */
private fun recipientShape(row: SealedCv, newer: Boolean): Any {
    if (row !is SealedCvArray) return "wrong_type"
    if (row.items.size != 5) return "wrong_length"
    if (!isUint(row.items[0])) return "wrong_type"
    val suite = asULong((row.items[0] as SealedCvInt).value)
    if (unregistered(suite, HPKE_BASE_XWING, newer)) return "unregistered_value"
    val fields = ArrayList<WireBytes>()
    for (at in 1..4) {
        val field = row.items[at] as? SealedCvBytes ?: return "wrong_type"
        if (at <= 2 && field.value.size != DIGEST.toLong()) return "wrong_length"
        fields.add(field.value)
    }
    return RecipientRow(suite, fields[0].toByteArray(), fields[1].toByteArray(), fields[2], fields[3])
}

/** Judges the recipient entries of an applied frame (P8 9.3), in list order. */
private fun judgeRecipients(
    rows: List<RecipientRow>,
    keyId: ByteArray,
    table: List<KeyEntry>,
    sealedIndexes: Set<Int>,
): Pair<List<AdmittedRecipient>, List<String>> {
    val known = HashMap<ByteString, Int>()
    for ((index, entry) in table.withIndex()) known[entry.keyId] = index
    known[ByteString(keyId)] = table.size
    val admitted = ArrayList<AdmittedRecipient>()
    val reasons = ArrayList<String>()
    var previous: RecipientRow? = null
    for ((sourceRow, row) in rows.withIndex()) {
        val before = previous
        val inOrder =
            before == null ||
                java.util.Arrays.compareUnsigned(row.recipientKeyId, before.recipientKeyId).let {
                    it > 0 || (it == 0 && java.util.Arrays.compareUnsigned(row.target, before.target) > 0)
                } // P8-57
        previous = row
        // P8-59: only a newer segment holds another suite here; its entry is not tried and no rule of 9.3 is judged on it.
        if (row.suite != HPKE_BASE_XWING) continue
        val target = known[ByteString(row.target)]
        if (row.encapsulation.size != WRAP_ENCAPSULATION.toLong() || row.wrapped.size != WRAP_WRAPPED.toLong()) {
            reasons.add("wrong_length") // P8-48
        } else if (target == null) {
            reasons.add("out_of_range") // P8-49, first clause
        } else if (target in sealedIndexes) {
            reasons.add("unordered_or_repeated") // P8-49, second clause
        } else if (!inOrder) {
            reasons.add("unordered_or_repeated") // P8-57
        } else {
            admitted.add(AdmittedRecipient(row.suite, ByteString(row.recipientKeyId), ByteString(row.target), ByteString(row.encapsulation), ByteString(row.wrapped)).also { it.sourceRow = sourceRow })
        }
    }
    return Pair(admitted, reasons)
}

/** One key entry of a keys payload, as read. */
private class KeysEntryFields(val keyId: ByteArray, val cipher: ULong, val context: WireBytes)

/** Reads the entries of a keys payload in the order of the bytes; the result is the entries, or the P1 reason. */
private fun keyFields(entries: List<SealedCv>, newer: Boolean): Any {
    val keys = ArrayList<KeysEntryFields>()
    for (key in entries) {
        if (key !is SealedCvArray) return "wrong_type"
        if (key.items.size != 3) return "wrong_length"
        val keyId = key.items[0] as? SealedCvBytes ?: return "wrong_type"
        if (keyId.value.size != DIGEST.toLong()) return "wrong_length"
        if (!isUint(key.items[1])) return "wrong_type"
        val cipher = asULong((key.items[1] as SealedCvInt).value)
        if (unregistered(cipher, AES256_GCM_SIV.toULong(), newer)) return "unregistered_value"
        val context = key.items[2] as? SealedCvBytes ?: return "wrong_type"
        keys.add(KeysEntryFields(keyId.value.toByteArray(), cipher, context.value))
    }
    return keys
}

/**
 * Judges one `keys` frame in the order of P8-59, then its recipient entries (9.3). Returns null when the frame is
 * not judged: its link is broken, or its payload is not verified (P8-59 judges the frames whose link is `linked`
 * or `healed` and whose payload is `verified`).
 */
@Suppress("CyclomaticComplexMethod", "ReturnCount")
private fun judgeKeys(frame: WireFrame, table: List<KeyEntry>, sealedIndexes: Set<Int>, following: WireFrame?, newer: Boolean): KeysVerdict? {
    val envelope = frame.envelope
    if (envelope !is Frame || frame.link.state == LinkState.BROKEN) return null
    if (frame.transparent || envelope.critical) return refused("forbidden_combination") // P8-6
    val decoded = frame.payload.decoded
    if (frame.payload.state != PayloadState.VERIFIED || decoded == null) return null
    if (envelope.storage != null) return refused("forbidden_combination") // P8-12
    val counts = keysCounts(envelope)
    if (counts is String) return refused(counts)
    val (entryCount, recipientCount) = counts as Pair<*, *>
    if ((entryCount as BigInteger) + (recipientCount as BigInteger) < BigInteger.ONE) return refused("out_of_range") // P8-10
    // P1 1.4: the head of the payload is judged first, so a head of another type or length stands even over cut bytes.
    try {
        Decoder(decoded.view, 0).record(2)
    } catch (error: WireError) {
        return refused(error.reason.text())
    }
    val payload =
        try {
            cborLoad(decoded.view).value
        } catch (_: SealedCborFailure) {
            return refused("decode_failed")
        }
    if (!(payload is SealedCvArray && payload.items.size == 2 && payload.items[0] is SealedCvArray && payload.items[1] is SealedCvArray)) {
        return refused("wrong_type")
    }
    val entries = (payload.items[0] as SealedCvArray).items
    val recipients = (payload.items[1] as SealedCvArray).items
    val fields = keyFields(entries, newer)
    if (fields is String) return refused(fields)
    @Suppress("UNCHECKED_CAST")
    val keys = fields as List<KeysEntryFields>
    val rows = ArrayList<RecipientRow>()
    for (row in recipients) {
        val shaped = recipientShape(row, newer)
        if (shaped is String) return refused(shaped)
        rows.add(shaped as RecipientRow)
    }
    if (entryCount != BigInteger.valueOf(entries.size.toLong()) || recipientCount != BigInteger.valueOf(recipients.size.toLong())) {
        return refused("inconsistent_counts") // P8-9
    }
    if (keys.any { it.context.size > MAX_KEY_CONTEXT }) return refused("wrong_length") // P8-11
    val seen = HashSet<ByteString>()
    for (entry in table) seen.add(entry.keyId)
    for (key in keys) { // P8-14
        if (!seen.add(ByteString(key.keyId))) return refused("unordered_or_repeated")
    }
    val index = table.size
    // P8-61: exactly one entry, the next item is a sealed frame under it, and no sealed frame earlier in the
    // segment is under it.
    if (keys.size != 1 || following == null || sealedKeyIndex(following) != index || index in sealedIndexes) {
        return refused("unordered_or_repeated")
    }
    val key = keys[0]
    val (admitted, reasons) = judgeRecipients(rows, key.keyId, table, sealedIndexes)
    return KeysVerdict(entry = KeyEntry(ByteString(key.keyId), key.cipher, ByteString(key.context), admitted), recipientReasons = reasons)
}

/**
 * Returns, for each key index, the first sealed frame under it and how many there are. A sealed frame is under
 * the entry that its `key_index` names, judged on the envelope alone whatever its link, payload or outcome (P8 4.3).
 */
private fun underEachEntry(frames: List<WireFrame>): Map<Int, Pair<Int, Int>> {
    val under = HashMap<Int, Pair<Int, Int>>()
    for (frame in frames) {
        val index = sealedKeyIndex(frame) ?: continue
        val (first, count) = under[index] ?: Pair(frame.position, 0)
        under[index] = Pair(minOf(first, frame.position), count + 1)
    }
    return under
}

/** The state of the opening of one segment: its key table, caches and findings. */
private class SealedOpening(
    val header: ByteString,
    val read: SealedRead,
    var items: List<Span>,
    var under: Map<Int, Pair<Int, Int>>,
    /** The registry version of the segment's header. */
    val version: ULong,
) {
    val table = ArrayList<KeyEntry>()
    val resolved = HashMap<Int, ByteArray?>()
    val keySources = ArrayList<Long>()
    val findings = ArrayList<SealedFinding>()
    val payloads = LinkedHashMap<Int, PayloadCheck>()
    val reservations = LinkedHashMap<Int, WireBytes>()
    val openedTypes = LinkedHashMap<Int, ULong>()

    /** Returns the offset and the length of the item at `position`. */
    fun span(position: Int): Pair<Long, Long> {
        val item = items[position]
        return Pair(item.offset, item.end - item.offset)
    }

    fun find(position: Int, code: String, reason: String?, count: ULong? = null) {
        val (offset, length) = span(position)
        findings.add(SealedFinding(position, code, reason, count, offset, length))
    }
}

private enum class ResolutionOutcome { KEY, NOT_HELD, CONFLICT }

/** The outcome of resolving one key entry (P8 9.4). */
private class KeyResolution(val segmentKey: ByteArray?, val outcome: ResolutionOutcome, val unwrapFailures: Int)

/**
 * Applies the keys frames of a segment and opens its sealed frames (P8 4.3, 7.2) as each frame reaches the fold; no frame
 * after the fold stop is judged or opened (P7 3.3 R11). The debits are made in the order of the segment's frames: the
 * unwrap of each admitted recipient entry (tag 1) before the first sealed frame under its key entry, and the opening
 * (tag 2) of each sealed frame before its decryption.
 */
internal class SegmentOpening private constructor(opener: ByteString, segment: WireSegment, read: SealedRead) {
    companion object {
        fun create(segment: WireSegment, read: SealedRead): SegmentOpening? =
            openerOf(segment, read.readerRegistry)?.let { SegmentOpening(it, segment, read) }
    }

    private var frames = segment.frames
    private val newer = checkNotNull(segment.opener.header).registryVersion > read.readerRegistry
    private val state = SealedOpening(opener, read, segment.items, underEachEntry(frames), checkNotNull(segment.opener.header).registryVersion)
    private val sealedIndexes = HashSet<Int>()
    private val applied = LinkedHashSet<Int>()
    private val refusedKeys = HashSet<Int>()
    private val inner = LinkedHashMap<Int, WireFrame>()
    private val reasons = LinkedHashMap<Int, SealedReason>()
    private val members = LinkedHashMap<Int, MemberIndex?>()
    private var ordinal = 0
    val result = OpenedSegment(inner, applied, reasons, state.findings, state.payloads, members, refusedKeys, state.reservations, state.openedTypes)

    /** Keep decided openings and their table when the decoded total changes the remaining wire. */
    fun continueWith(segment: WireSegment) {
        frames = segment.frames
        state.items = segment.items
        state.under = underEachEntry(frames)
        for ((at, finding) in state.findings.withIndex()) {
            if (finding.code != "segment_key_not_held") continue
            val frame = frames.first { it.position == finding.position }
            val count = state.under.getValue(checkNotNull(sealedKeyIndex(frame))).second.toULong()
            state.findings[at] = finding.copy(count = count)
        }
    }

    fun frame(at: Int, frame: WireFrame, stopped: Boolean) {
        val position = frame.position
        val thisOrdinal = ordinal
        if (!frame.transparent && frame.link.effectiveIdentifier != null) ordinal += 1
        if (stopped) return
        if (frame.frameType == KEYS_FRAME) {
            val following = frames.subList(at + 1, frames.size).firstOrNull { !it.transparent }
            val verdict = judgeKeys(frame, state.table, sealedIndexes, following, newer) ?: return
            if (verdict.reason != null) { // P8-13: one finding, the frame is not applied
                state.find(position, "malformed_value", verdict.reason)
                refusedKeys.add(position)
                return
            }
            for (reason in verdict.recipientReasons) state.find(position, "malformed_value", reason) // P8 9.3: one per entry
            val entry = verdict.entry
            if (entry != null) {
                state.table.add(entry)
                state.keySources.add(state.items[position].offset)
                applied.add(position)
            }
            return
        }
        if (frame.frameType != SEALED_FRAME) return
        val index = sealedKeyIndex(frame)
        if (index != null) sealedIndexes.add(index)
        if (frame.transparent || frame.link.state == LinkState.BROKEN) return // P8 7.2 step 1: not judged, not opened
        if (index == null || frame.envelope !is Frame) { // P8-19: no key index, or an envelope that is not read
            reasons[position] = if (frame.endsAtPayload) SealedReason.DAMAGED else SealedReason.MALFORMED
            return
        }
        val opened = openSealed(frame, thisOrdinal, state)
        if (opened.frame != null) {
            inner[position] = opened.frame
        } else if (opened.member != null) {
            members[position] = opened.member.index
            if (opened.member.index == null) reasons[position] = SealedReason.MALFORMED
        } else {
            reasons[position] = opened.reason!!
        }
    }
}

/** A sealed member index that opened to an inner frame (P8 6.7); `index` is null when its content or payload fails P8-43. */
private class MemberOpened(val index: MemberIndex?)

/** The inner frame or member index of a sealed frame that opened, or the opaque reason it did not. */
private class SealedOutcome(val frame: WireFrame?, val reason: SealedReason?, val member: MemberOpened?) {
    constructor(frame: WireFrame) : this(frame, null, null)

    constructor(reason: SealedReason) : this(null, reason, null)

    constructor(member: MemberOpened) : this(null, null, member)
}

private fun malformed(frame: WireFrame, state: SealedOpening, reason: String): SealedOutcome {
    state.find(frame.position, "malformed_value", reason)
    return SealedOutcome(SealedReason.MALFORMED)
}

private fun damagedPayload(state: SealedOpening, position: Int): SealedOutcome {
    state.payloads[position] = PayloadCheck(PayloadState.DAMAGED, null)
    return SealedOutcome(SealedReason.DAMAGED)
}

private data class OpeningInput(val key: ByteString, val associated: ByteString)
private data class OpenedBytes(val plain: ByteArray?, val failure: String?)
private data class UnwrapInput(val opener: ByteString, val entry: Long, val row: Int)

private fun countFailedOpening(state: SealedOpening, segmentKey: ByteArray) {
    val key = ByteString(segmentKey)
    state.read.failedOpenings[key] = (state.read.failedOpenings[key] ?: 0) + 1
}

/** Runs steps 2 to 9 of P8 7.2 for one sealed frame; returns its inner frame or reason. */
private fun openSealed(frame: WireFrame, ordinal: Int, state: SealedOpening): SealedOutcome {
    val envelope = frame.envelope as Frame
    if (frame.payload.state != PayloadState.VERIFIED) {
        // P8 7.2 step 1: above the reader's capacity the frame is opaque with `exceeds_capacity`; its finding is the
        // payload check's (P1, step 1).
        if (payloadRefused(frame)) {
            return SealedOutcome(SealedReason.EXCEEDS_CAPACITY)
        }
        return SealedOutcome(SealedReason.DAMAGED)
    }
    // P8 7.2 step 2: P8-19 to P8-22, in order; the first violation is the frame's finding.
    val loaded =
        try {
            cborLoad(envelope.content.view)
        } catch (failure: SealedCborFailure) {
            return malformed(frame, state, if (failure.truncated) "wrong_length" else "wrong_type")
        }
    if (!loaded.canonical || loaded.end != envelope.content.view.size) return malformed(frame, state, "not_deterministic")
    val content = loaded.value
    if (content !is SealedCvArray) return malformed(frame, state, "wrong_type")
    if (content.items.size != 3) return malformed(frame, state, "wrong_length")
    val keyIndex = content.items[0]
    val claimed = content.items[1]
    val sv = content.items[2]
    if (!(isUint(keyIndex) && isUint(claimed) && sv is SealedCvBytes)) return malformed(frame, state, "wrong_type") // P8-19
    if (sv.value.size != DIGEST.toLong()) return malformed(frame, state, "wrong_length") // P8-19, the bytes32 sv
    if (envelope.storage != null) return malformed(frame, state, "forbidden_combination") // P8-19: stored plain
    val ciphertextSize = envelope.storedPayload.view.size
    val index = (keyIndex as SealedCvInt).value
    if (index >= BigInteger.valueOf(state.table.size.toLong())) return malformed(frame, state, "out_of_range") // P8-20
    if ((claimed as SealedCvInt).value != BigInteger.valueOf(ordinal.toLong())) return malformed(frame, state, "sealed_ordinal") // P8-21
    if (ciphertextSize < MIN_SEALED_PAYLOAD || ciphertextSize > MAX_SEALED_PAYLOAD) return malformed(frame, state, "out_of_range") // P8-22
    val segmentKey = resolveEntry(state, index.toInt()) ?: return SealedOutcome(SealedReason.MISSING_KEY) // P8 9.4
    if ((state.read.failedOpenings[ByteString(segmentKey)] ?: 0) >= MAX_FAILED_OPENINGS) { // P8-37
        state.find(frame.position, "exceeds_capacity", "failed_openings", MAX_FAILED_OPENINGS.toULong())
        return SealedOutcome(SealedReason.EXCEEDS_CAPACITY)
    }
    val entry = state.table[index.toInt()]
    val associated = CborOut.encode(listOf(state.header.bytes, entry.keyId.bytes, entry.context.bytes, index.toLong(), claimed.value.toLong()))
    val offset = state.items[frame.position].offset
    val replayKey = OpeningInput(ByteString(segmentKey), ByteString(associated))
    val attempt = replayed(state.read.replay, offset, replayKey) {
        state.read.budget.debit(CRYPTOGRAPHIC, SEALED_OPENING, "sealed_opening", primitiveCharge(OPENING_CHARGE, ciphertextSize))
        val (aeadKey, commitKey) = deriveSealKeys(segmentKey)
        val plain = openGcmSiv(aeadKey, sv.value.copyOfRange(0, SIV_NONCE.toLong()), envelope.storedPayload.bytes, associated)
        when {
            plain == null -> OpenedBytes(null, "aead")
            !MessageDigest.isEqual(hmac(commitKey, associated, plain), sv.value.toByteArray()) -> OpenedBytes(null, "commitment")
            else -> OpenedBytes(plain, null)
        }
    }
    if (attempt.failure != null) {
        countFailedOpening(state, segmentKey)
        state.find(frame.position, "seal_failed", attempt.failure)
        return damagedPayload(state, frame.position)
    }
    return inner(frame, checkNotNull(attempt.plain), state, ordinal, index.toInt())
}

/**
 * Resolves the segment key of a key entry once for the read (P8 9.4) and reports it. The findings are reported at
 * the first sealed frame under the entry: one `unwrap_failed` for each unwrap that fails, a `key_conflict` when
 * two candidates differ, and one `segment_key_not_held` with the count of the frames under the entry when there is
 * no candidate.
 */
private fun resolveEntry(state: SealedOpening, index: Int): ByteArray? {
    if (index !in state.resolved) {
        val resolution = resolve(state, index)
        val (first, count) = state.under.getValue(index)
        repeat(resolution.unwrapFailures) { state.findings.add(SealedFinding(first, "unwrap_failed")) }
        when (resolution.outcome) {
            ResolutionOutcome.CONFLICT -> state.findings.add(SealedFinding(first, "key_conflict"))
            ResolutionOutcome.NOT_HELD -> state.findings.add(SealedFinding(first, "segment_key_not_held", count = count.toULong()))
            ResolutionOutcome.KEY -> Unit
        }
        state.resolved[index] = resolution.segmentKey
    }
    return state.resolved[index]
}

/** Resolves the segment key of a key entry (P8 9.4), debiting each unwrap at tag 1. */
private fun resolve(state: SealedOpening, index: Int): KeyResolution {
    val entry = state.table[index]
    val read = state.read
    val header = state.header
    // A cipher the reader does not hold has no candidate (9.4, step 1 and step 3).
    if (entry.cipher != AES256_GCM_SIV.toULong()) return KeyResolution(null, ResolutionOutcome.NOT_HELD, 0)
    val candidates = LinkedHashSet<ByteString>()
    var failures = 0
    read.sealing.segmentKeys[entry.keyId]?.let { candidates.add(it) }
    // The recipients of the segment whose target is this entry, in the order of entries (9.3, 9.4): a later keys frame may name an earlier key entry.
    for ((source, installed) in state.table.withIndex()) {
        for (recipient in installed.recipients) {
            if (recipient.target != entry.keyId) continue
            val seed = read.sealing.recipientSeeds[Pair(recipient.suite, recipient.recipientKeyId)] ?: continue
            val attempt = replayed(read.replay, state.keySources[source], UnwrapInput(header, state.keySources[index], recipient.sourceRow)) {
                read.budget.debit(CRYPTOGRAPHIC, SEALED_KEY_RESOLUTION, "unwrap", primitiveCharge(UNWRAP_CHARGE, recipient.wrapped.bytes.size.toLong()))
                val info = CborOut.encode(listOf(header.bytes, recipient.suite, recipient.recipientKeyId.bytes, entry.keyId.bytes))
                unwrapSegmentKey(seed.bytes, recipient.encapsulation.bytes, recipient.wrapped.bytes, info)?.let(::ByteString)
            }
            if (attempt == null) failures++ else candidates.add(attempt)
        }
    }
    if (candidates.isEmpty()) return KeyResolution(null, ResolutionOutcome.NOT_HELD, failures)
    if (candidates.size > 1) return KeyResolution(null, ResolutionOutcome.CONFLICT, failures)
    return KeyResolution(candidates.first().bytes, ResolutionOutcome.KEY, failures)
}

// ---------------------------------------------------------------- the inner frame

private fun damaged(frame: WireFrame, state: SealedOpening, reason: String): SealedOutcome {
    state.find(frame.position, "damaged_frame", reason)
    return damagedPayload(state, frame.position)
}

private fun codecRefused(frame: WireFrame, state: SealedOpening): SealedOutcome {
    state.find(frame.position, "malformed_value", "codec_constraint")
    damagedPayload(state, frame.position)
    return SealedOutcome(SealedReason.MALFORMED) // the opaque reason of a clear frame's codec_constraint
}

/** The inner payload fields judged by [innerPayload]. */
private class InnerFields(val payload: WireBytes, val length: ULong, val digest: WireBytes, val codec: ULong?)

/** The decoded inner payload, or the reason it was not opened. */
private class InnerDecoded(val bytes: WireBytes?, val refusal: SealedOutcome?)

/**
 * Checks the inner payload by steps 1 to 7 of the payload check of P1 (P8 7.2 step 9). The decoded size is judged
 * against the reader's per-frame limit and the decoded length is charged to the read's total before any decoding.
 * A `zstd` payload is decoded and checked as the container checks a clear compressed payload; any other codec is
 * `unknown_codec` with payload state `unchecked`.
 */
private fun innerPayload(frame: WireFrame, state: SealedOpening, fields: InnerFields): InnerDecoded {
    val position = frame.position
    if (fields.length > state.read.decodedBytesPerFrame) { // P1 5.4, step 1: decoded_size
        state.find(position, "exceeds_capacity", "decoded_size", fields.length)
        state.payloads[position] = PayloadCheck(PayloadState.UNCHECKED, null, PayloadReason.DECODED_SIZE)
        return InnerDecoded(null, SealedOutcome(SealedReason.EXCEEDS_CAPACITY))
    }
    val refused = state.read.chargeInner(fields.length) // P1 5.4, step 1: total
    if (refused != null) {
        state.find(position, "exceeds_capacity", "total_decoded", refused)
        state.payloads[position] = PayloadCheck(PayloadState.UNCHECKED, null, PayloadReason.TOTAL_DECODED, refused)
        return InnerDecoded(null, SealedOutcome(SealedReason.EXCEEDS_CAPACITY))
    }
    val codec = fields.codec
    if (codec != null && codec != ZSTD_CODEC) {
        state.findings.add(SealedFinding(position, "unknown_enumeration_value", "unknown_codec", subject = Pair(SUBJECT_KIND_CODEC, codec)))
        state.payloads[position] = PayloadCheck(PayloadState.UNCHECKED, null, PayloadReason.UNKNOWN_CODEC, codec = codec)
        return InnerDecoded(null, SealedOutcome(SealedReason.UNKNOWN_CODEC))
    }
    // The checks of the payload from step 3 on are those of the container: an unlimited budget keeps them
    // free of the limits and the total that were applied above.
    val storage = if (codec == null) null else CompressedStorage(codec, ByteString(ByteArray(0)))
    val checked =
        PayloadBudget(UINT_MAX, UINT_MAX, UINT_MAX).checkFields(
            PayloadFields(ByteString(ByteArray(0)), fields.length, ByteString(fields.digest), storage, ByteString(fields.payload), 0),
            null,
        )
    return when (checked.reason) {
        PayloadReason.CODEC_CONSTRAINT -> InnerDecoded(null, codecRefused(frame, state))
        PayloadReason.DECODE_FAILED -> InnerDecoded(null, damaged(frame, state, "decode_failed"))
        PayloadReason.DECODED_LENGTH -> InnerDecoded(null, damaged(frame, state, "decoded_length"))
        PayloadReason.PAYLOAD_DIGEST -> InnerDecoded(null, damaged(frame, state, "payload_digest"))
        else -> InnerDecoded(checked.decoded!!.view, null)
    }
}

private fun memberMalformed(frame: WireFrame, state: SealedOpening, reason: String): SealedOutcome {
    malformed(frame, state, reason)
    return SealedOutcome(MemberOpened(null))
}

/** The ordinal and the key index of the sealed frame that holds a member index. */
private class MemberFrame(val ordinal: Int, val keyIndex: Int)

/** The grammar of a member index payload, the first violation in the order of its bytes. */
internal fun readMemberEntries(decoder: Decoder): List<MemberEntry> {
    val entries = ArrayList<MemberEntry>()
    var remaining = decoder.array()
    while (remaining > 0uL) {
        remaining -= 1uL
        decoder.record(3)
        val digest = decoder.byteView(DIGEST)
        entries.add(MemberEntry(ByteString(digest), decoder.uint(), decoder.uint()))
    }
    return entries
}

/**
 * Judges the content and the decoded payload of a sealed member index (P8 8.3, P8-43). The payload is the list of
 * member entries, `E` of it. The layout and the claims of the index are judged after the fold, from the frames of
 * the segment (P8-62, P8-44).
 */
private fun memberIndex(frame: WireFrame, state: SealedOpening, held: MemberFrame, content: SealedCv, decoded: WireBytes): SealedOutcome {
    if (content !is SealedCvArray || content.items.size != 2) {
        return memberMalformed(frame, state, if (content !is SealedCvArray) "wrong_type" else "wrong_length")
    }
    val first = content.items[0]
    val count = content.items[1]
    if (!(isUint(first) && isUint(count))) return memberMalformed(frame, state, "wrong_type")
    val entries: List<MemberEntry>
    try {
        val decoder = Decoder(decoded, 0)
        entries = readMemberEntries(decoder)
        if (decoder.offset != decoded.size) decoder.fail(WireReason.WRONG_LENGTH, decoder.offset)
    } catch (error: WireError) {
        return memberMalformed(frame, state, error.reason.text())
    }
    val firstOrdinal = (first as SealedCvInt).value
    if ((count as SealedCvInt).value != BigInteger.valueOf(entries.size.toLong())) return memberMalformed(frame, state, "inconsistent_counts") // P8-43
    if (firstOrdinal >= BigInteger.valueOf(held.ordinal.toLong())) return memberMalformed(frame, state, "out_of_range") // P8-43
    if ((1 until entries.size).any { compareMemberEntries(entries[it - 1], entries[it]) >= 0 }) {
        return memberMalformed(frame, state, "unordered_or_repeated") // P8-43
    }
    return SealedOutcome(MemberOpened(MemberIndex(frame.position, held.ordinal, held.keyIndex, asULong(firstOrdinal), entries)))
}

/** The record of `sealed_inner` (P8 6.6) as step 8 read it. `codec` is null for `stored_plain`, else the codec or the unknown tag. */
private class InnerRecord(
    val type: ULong,
    val held: Boolean,
    val content: WireBytes,
    val fields: InnerFields,
    val compressed: Boolean,
    val end: Long,
)

/** The reason of a step 8 violation that no rule of the typed decoder states. */
private class InnerRefused(val reason: String) : RuntimeException(null, null, false, false)

/**
 * P8-32: the first item of the plaintext against `sealed_inner`, the first violation in the order of its bytes. A segment
 * `newer` than the reader can hold an inner type, a storage tag or a codec that the reader does not. Throws [WireError]
 * or [InnerRefused].
 */
private fun innerRecord(plain: WireBytes, version: ULong, reader: ULong): InnerRecord {
    val newer = version > reader
    val decoder = Decoder(plain, 0)
    decoder.record(6)
    val typeAt = decoder.offset
    val type = decoder.uint()
    val known = type in INNER_FRAME_TYPES || type == SEALED_MEMBERS
    val held = known || (type == SNAPSHOT_INNER && reader >= 3uL)
    if (type == 0uL || (!held && !newer)) decoder.fail(WireReason.UNREGISTERED_VALUE, typeAt)
    // P2-57: the reader holds the type and the segment's version does not.
    if (held && type == SNAPSHOT_INNER && version < 3uL) throw InnerRefused("forbidden_combination")
    val contentAt = decoder.offset
    when {
        !held -> decoder.closedItem()
        type == SEALED_MEMBERS -> {
            decoder.record(2)
            decoder.uint()
            decoder.uint()
        }
        type == SNAPSHOT_INNER -> decoder.record(0)
        else -> checkContent(decoder, INNER_FRAME_TYPES.getValue(type), lastFrameType(reader))
    }
    val content = plain.slice(contentAt, decoder.offset)
    val length = decoder.uint()
    val digest = decoder.byteView(DIGEST)

    val storageAt = decoder.offset
    val size = decoder.array()
    if (size == 0uL) decoder.fail(WireReason.WRONG_LENGTH, storageAt)
    val tagAt = decoder.offset
    val tag = decoder.uint()
    var codec: ULong? = null
    when {
        tag == 0uL -> decoder.fail(WireReason.UNREGISTERED_VALUE, tagAt)
        tag == 1uL -> if (size != 1uL) decoder.fail(WireReason.WRONG_LENGTH, storageAt)
        tag == 2uL -> {
            if (size != 2uL) decoder.fail(WireReason.WRONG_LENGTH, storageAt)
            val codecAt = decoder.offset
            codec = decoder.uint()
            if (codec == 0uL || (!newer && codec != ZSTD_CODEC)) decoder.fail(WireReason.UNREGISTERED_VALUE, codecAt)
        }
        // P1-40b: a reader that holds `stored_reference` refuses it inside a seal.
        tag == STORED_REFERENCE && reader >= 3uL -> throw InnerRefused("forbidden_combination")
        !newer -> decoder.fail(WireReason.UNREGISTERED_VALUE, tagAt)
        else -> {
            var rest = size - 1uL
            while (rest > 0uL) {
                rest -= 1uL
                decoder.closedItem()
            }
            codec = tag
        }
    }
    val payload = decoder.byteView()
    return InnerRecord(type, held, content, InnerFields(payload, length, digest, codec), tag == 2uL, decoder.offset)
}

/** The first violation of the padding (P8-31) and then of the field rules of the envelope alone (P8 7.2 step 8), or null. */
private fun innerFieldFault(plain: ByteArray, record: InnerRecord): String? {
    val end = Math.toIntExact(record.end)
    return when {
        plain.size - end != padme(end) - end || (end until plain.size).any { plain[it].toInt() != 0 } -> "padding"
        record.type == EXTERNAL_INNER && record.fields.length != 0uL -> "out_of_range" // P4-18
        record.held && record.type == SNAPSHOT_INNER && record.compressed -> "forbidden_combination" // P8-66
        record.compressed && record.fields.length == 0uL -> "forbidden_combination"
        else -> null
    }
}

/** The offset of the first item of the inner record deeper than the nesting limit, or null. */
private fun recordRefusal(plain: ByteArray): Int? =
    try {
        itemEnd(plain, 0, plain.size, NESTING_LIMIT)
        null
    } catch (error: FramingException) {
        error.offset.takeIf { error.reason == StopReason.NESTING_DEPTH }
    }

/** The refusal of an opened frame for its depth: no failed opening, and the fold goes on (P8 7.2, DEPTH). */
private fun tooDeep(frame: WireFrame, state: SealedOpening): SealedOutcome {
    val depth = NESTING_REFUSED_DEPTH.toULong()
    state.find(frame.position, "exceeds_capacity", "nesting_depth", depth)
    state.payloads[frame.position] = PayloadCheck(PayloadState.UNCHECKED, null, PayloadReason.NESTING_DEPTH, depth)
    return SealedOutcome(SealedReason.EXCEEDS_CAPACITY)
}

/**
 * Judges the padded plaintext (P8 6.5, 6.6, 7.2 steps 8 to 10) and makes the inner frame. A violation of step 8 is the
 * frame's `malformed_value` with the reason P1 gives.
 */
private fun inner(frame: WireFrame, plain: ByteArray, state: SealedOpening, ordinal: Int, keyIndex: Int): SealedOutcome {
    val bounded = state.read.readerRegistry >= 3uL
    // P8 7.2, DEPTH: the record is a root of its own. No rule reads a byte at or after the first item too deep.
    val refusal = if (bounded) recordRefusal(plain) else null
    val record =
        try {
            innerRecord(WireBytes.of(plain).slice(0, refusal?.toLong() ?: plain.size.toLong()), state.version, state.read.readerRegistry)
        } catch (error: WireError) {
            return if (refusal != null && error.offset >= refusal) tooDeep(frame, state) else malformed(frame, state, error.reason.text())
        } catch (refused: InnerRefused) {
            return malformed(frame, state, refused.reason)
        }
    if (refusal != null) return tooDeep(frame, state)
    innerFieldFault(plain, record)?.let { return malformed(frame, state, it) }
    val decoded = innerPayload(frame, state, record.fields)
    if (decoded.bytes == null) return decoded.refusal!!
    state.openedTypes[frame.position] = record.type
    val innerType = if (record.type == SEALED_MEMBERS) null else if (record.type == SNAPSHOT_INNER) SNAPSHOT_FRAME else INNER_FRAME_TYPES[record.type]
    val versions = RegistryVersions(state.version, state.read.readerRegistry)
    if (bounded && record.held && depthRefused(innerType, decoded.bytes, record.content, versions)) {
        if (INNER_FRAME_TYPES[record.type] == 1uL) state.reservations[frame.position] = record.content
        return tooDeep(frame, state)
    }
    // Step 10: an unknown inner type, critical as every inner type is, comes first (P8-33).
    if (!record.held) {
        state.findings.add(SealedFinding(frame.position, "unsupported_critical", subject = Pair(SUBJECT_FRAME_TYPE, SEALED_FRAME)))
        return SealedOutcome(SealedReason.UNSUPPORTED_CRITICAL)
    }
    if (record.type == SEALED_MEMBERS) {
        return memberIndex(frame, state, MemberFrame(ordinal, keyIndex), cborLoad(record.content).value, decoded.bytes)
    }
    val envelope = frame.envelope as Frame
    val frameType = if (record.type == SNAPSHOT_INNER) SNAPSHOT_FRAME else INNER_FRAME_TYPES.getValue(record.type)
    val opened =
        Frame(
            frameType = frameType,
            critical = true, // every inner type is critical (P8-33)
            transparent = false,
            content = ByteString(record.content),
            decodedLength = record.fields.length,
            payloadDigest = ByteString(record.fields.digest),
            storage = null,
            storedPayload = ByteString(decoded.bytes),
            identifier = envelope.identifier,
            signatures = emptyList(),
            encodedSignaturesSize = 0,
            identityFields = envelope.identityFields,
            nextOffset = envelope.nextOffset,
        )
    return SealedOutcome(
        WireFrame(frame.position, frameType, false, opened, frame.link, PayloadCheck(PayloadState.VERIFIED, true, decoded = ByteString(decoded.bytes)), frame.detached),
    )
}
