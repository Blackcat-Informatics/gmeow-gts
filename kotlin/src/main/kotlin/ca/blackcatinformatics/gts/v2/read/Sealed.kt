// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.NESTING_REFUSED_DEPTH
import ca.blackcatinformatics.gts.v2.RegistryVersions
import ca.blackcatinformatics.gts.v2.cborPayloadTypes
import ca.blackcatinformatics.gts.v2.nestingLimitFor
import java.security.GeneralSecurityException
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.modes.GCMSIVBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters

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
 * `unknown_codec`). A sealed member index (inner type 10) is judged for P8-43 here ([MemberIndex]) and for its
 * layout and claims after the fold by [judgeMemberIndexes].
 */

/** The reason a sealed frame did not open (the opaque reason of P7). */
enum class SealedReason {
    MALFORMED,
    DAMAGED,
    MISSING_KEY,
    EXCEEDS_CAPACITY,
    UNKNOWN_CODEC,

    /** An inner type that the reader does not hold, in a segment above its registry version (P8-33, step 10). */
    UNSUPPORTED_CRITICAL,
    ;

    val text: String get() = name.lowercase()
}

/** The subject kind of a codec (P2 `subject_kind` tag 1), the subject of `unknown_codec`. */
const val SUBJECT_KIND_CODEC = 1uL
const val KEYS_FRAME = 17uL
const val SEALED_FRAME = 18uL

// The frame type of each `sealed_inner_type` that this reader folds (P8 3.2, P1 3.1). Inner types 1 to 7 are
// frame types of the same number; `external` (8) is frame type 12, `pack` (9) is frame type 13 and `snapshot` (11), which
// registry version 3 adds, is frame type 19.
private val INNER_FRAME_TYPES: Map<ULong, ULong> =
    (1uL..7uL).associateWith { it } + mapOf(8uL to 12uL, 9uL to 13uL, SEALED_SNAPSHOT to SNAPSHOT_FRAME)
private const val TERMS_FRAME = 1uL
private const val EXTERNAL_INNER = 8uL
private const val SEALED_MEMBERS = 10uL
private const val SEALED_SNAPSHOT = 11uL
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
private val SUITE_ID = byteArrayOf(0x48, 0x50, 0x4b, 0x45, 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02)
private val HPKE_V1 = "HPKE-v1".encodeToByteArray()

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
 * table applies; `malformedKeys` the positions of the judged keys frames that P8-13 does not apply; `reasons` the opaque
 * reason of each sealed frame that did not open; `findings` the findings in
 * the order that the steps produced them; `payloads` the payload check of each sealed frame whose opening changed
 * its payload state (P8 7.2 steps 6, 7 and 9), keyed by position (a frame not listed keeps its own); `members` each
 * sealed member index that opened (P8 8.3), keyed by position, null when its content or payload fails P8-43 so that
 * its layout is not judged; `reservations` the content of each opened `terms` frame refused for its depth, whose
 * well-formed runs still reserve their ids; `openedTypes` the inner type of each sealed frame whose steps 8 and 9 passed,
 * which is resolved whatever the depth of its payload or step 10 then decides (P8-62, P8 6.7).
 */
data class OpenedSegment(
    val inner: Map<Int, WireFrame> = emptyMap(),
    val appliedKeys: Set<Int> = emptySet(),
    val malformedKeys: Set<Int> = emptySet(),
    val reasons: Map<Int, SealedReason> = emptyMap(),
    val findings: List<SealedFinding> = emptyList(),
    val payloads: Map<Int, PayloadCheck> = emptyMap(),
    val members: Map<Int, MemberIndex?> = emptyMap(),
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

/**
 * Returns the `key_index` of a sealed frame, read from its envelope alone (P8 6.1, P8-49): the first element of its content
 * where that is a `uint`, whatever fault the envelope has after it.
 */
fun sealedKeyIndex(frame: WireFrame): Int? {
    val content = (frame.envelope as? Frame)?.content?.view ?: frame.failedContent
    if (frame.frameType != SEALED_FRAME || content == null) return null
    val record = readHead(content, 0, 0)
    if (record.major != 4 || record.argument == 0uL) return null
    val index = readHead(content, record.end, 0)
    return if (index.major == 0) checkNotNull(index.argument).toIndex() else null
}

/** A table index; one that no table holds is cut to `Int.MAX_VALUE`. */
private fun ULong.toIndex(): Int = coerceAtMost(Int.MAX_VALUE.toULong()).toInt()

/** The judgement of one `keys` frame (P8 4.2, 4.3, 9.3): the one refusal reason, or the entry it applies and its recipient reasons. */
private class KeysVerdict(val reason: String? = null, val entry: KeyEntry? = null, val recipientReasons: List<String> = emptyList())

private fun refused(reason: String): KeysVerdict = KeysVerdict(reason = reason)

/** One recipient entry as its five fields (P8 4.2). */
private class RecipientRow(val suite: ULong, val recipientKeyId: ByteArray, val target: ByteArray, val encapsulation: WireBytes, val wrapped: WireBytes)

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

/** The key entries and recipient entries of a `keys` payload (P8 4.2). */
private class KeysPayload(val keys: List<KeysEntryFields>, val rows: List<RecipientRow>)

/**
 * Reads the decoded payload of a `keys` frame against `keys_payload` in the order of its bytes (P8-59); the first violation
 * throws. In a segment above the reader's registry version ([newer]) a `cipher` or a `suite` that the reader does not hold is
 * no violation (P1 2.7). The grammar names every item, none as deep as the nesting limit, so it fails before any item that a
 * depth refusal concerns (P1 6.3a, SHALLOW FINDINGS).
 */
private fun keysPayload(decoded: WireBytes, newer: Boolean): KeysPayload {
    val decoder = Decoder(decoded, 0)
    fun code(last: ULong) = decoder.uint(1uL, if (newer) UINT_MAX else last, WireReason.UNREGISTERED_VALUE)
    decoder.record(2)
    val keys = decoder.list {
        decoder.record(3)
        KeysEntryFields(decoder.bytes(DIGEST), code(AES256_GCM_SIV.toULong()), decoder.byteView())
    }
    val rows = decoder.list {
        decoder.record(5)
        RecipientRow(code(HPKE_BASE_XWING), decoder.bytes(DIGEST), decoder.bytes(DIGEST), decoder.byteView(), decoder.byteView())
    }
    if (decoder.offset != decoded.size) throw WireError(WireReason.WRONG_LENGTH, decoder.offset)
    return KeysPayload(keys, rows)
}

/** The counts that the content record of a `keys` frame states, and its payload. */
private class KeysRecord(val entryCount: ULong, val recipientCount: ULong, val payload: KeysPayload)

/**
 * Reads a `keys` frame by the first rules of P8-59 in their order: the storage, which [plain] states, the sum of the counts of
 * [content], then the grammar of [decoded]. The first violation throws, with its offset in the payload or `0` before it.
 */
private fun keysRecord(content: WireBytes, plain: Boolean, decoded: WireBytes, newer: Boolean): KeysRecord {
    if (!plain) throw WireError(WireReason.FORBIDDEN_COMBINATION, 0) // P8-12
    val counts = Decoder(content, 0)
    counts.record(2)
    val entryCount = counts.uint()
    val recipientCount = counts.uint()
    if (entryCount == 0uL && recipientCount == 0uL) throw WireError(WireReason.OUT_OF_RANGE, 0) // P8-10
    return KeysRecord(entryCount, recipientCount, keysPayload(decoded, newer))
}

/** Checks a `keys` frame by the rules of [keysRecord]; the first violation throws. */
internal fun checkKeysRecord(content: WireBytes, plain: Boolean, decoded: WireBytes, newer: Boolean) {
    keysRecord(content, plain, decoded, newer)
}

/** Reads an array of any length; each element takes at least one byte, so a length that the bytes do not hold fails. */
private fun <T> Decoder.list(read: () -> T): List<T> {
    val items = ArrayList<T>()
    var left = array()
    while (left > 0uL) {
        items.add(read())
        left -= 1uL
    }
    return items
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
    val record =
        try {
            keysRecord(envelope.content.view, envelope.storage == null, decoded.view, newer)
        } catch (error: WireError) {
            return refused(error.reason.text())
        }
    val keys = record.payload.keys
    val rows = record.payload.rows
    if (record.entryCount != keys.size.toULong() || record.recipientCount != rows.size.toULong()) return refused("inconsistent_counts") // P8-9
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
    /** The registry versions of the segment and of the reader (P1 2.7). */
    val versions: RegistryVersions,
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
 * Applies the keys frames of a segment and opens its sealed frames (P8 4.3, 7.2) as each frame reaches the fold (R11).
 * The debits are made in the order of the segment's frames: the unwrap of each admitted recipient entry (tag 1) before
 * the first sealed frame under its key entry, and the opening (tag 2) of each sealed frame before its decryption.
 */
internal class SegmentOpening private constructor(opener: ByteString, segment: WireSegment, read: SealedRead) {
    companion object {
        fun create(segment: WireSegment, read: SealedRead): SegmentOpening? =
            openerOf(segment, read.readerRegistry)?.let { SegmentOpening(it, segment, read) }
    }

    private var frames = segment.frames
    private val state =
        SealedOpening(opener, read, segment.items, underEachEntry(frames), RegistryVersions(checkNotNull(segment.opener.header).registryVersion, read.readerRegistry))
    private val sealedIndexes = HashSet<Int>()
    private val applied = LinkedHashSet<Int>()
    private val malformedKeys = LinkedHashSet<Int>()
    private val inner = LinkedHashMap<Int, WireFrame>()
    private val reasons = LinkedHashMap<Int, SealedReason>()
    private val members = LinkedHashMap<Int, MemberIndex?>()
    private var ordinal = 0
    val result =
        OpenedSegment(inner, applied, malformedKeys, reasons, state.findings, state.payloads, members, state.reservations, state.openedTypes)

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

    /** Refuses an opened frame for the depth of its decoded inner payload (P8 7.2, DEPTH), once the fold has settled it. */
    fun refuseDepth(position: Int) {
        val refused = inner.remove(position)?.envelope as? Frame
        if (refused?.frameType == TERMS_FRAME) state.reservations[position] = refused.content.view
        reasons[position] = tooDeep(position, state).reason!!
    }

    /** Judges the frame at index [at] of the segment where it reaches the fold. A frame after the fold [stopped] is not opened. */
    fun frame(at: Int, frame: WireFrame, stopped: Boolean) {
        val position = frame.position
        val thisOrdinal = ordinal
        if (!frame.transparent && frame.link.effectiveIdentifier != null) ordinal += 1
        if (stopped) return
        if (frame.frameType == KEYS_FRAME) {
            val following = frames.subList(at + 1, frames.size).firstOrNull { !it.transparent }
            val verdict = judgeKeys(frame, state.table, sealedIndexes, following, state.versions.newer) ?: return
            if (verdict.reason != null) { // P8-13: one finding, the frame is not applied
                state.find(position, "malformed_value", verdict.reason)
                malformedKeys.add(position)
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
    val content = Decoder(envelope.content.view, 0)
    val keyIndex: ULong
    val claimed: ULong
    val sv: WireBytes
    try {
        content.record(3)
        keyIndex = content.uint()
        claimed = content.uint()
        sv = content.byteView(DIGEST)
    } catch (error: WireError) {
        return malformed(frame, state, error.reason.text())
    }
    if (envelope.storage != null) return malformed(frame, state, "forbidden_combination") // P8-19: stored plain
    val ciphertextSize = envelope.storedPayload.view.size
    if (keyIndex >= state.table.size.toULong()) return malformed(frame, state, "out_of_range") // P8-20
    if (claimed != ordinal.toULong()) return malformed(frame, state, "sealed_ordinal") // P8-21
    if (ciphertextSize < MIN_SEALED_PAYLOAD || ciphertextSize > MAX_SEALED_PAYLOAD) return malformed(frame, state, "out_of_range") // P8-22
    val index = keyIndex.toIndex()
    val segmentKey = resolveEntry(state, index) ?: return SealedOutcome(SealedReason.MISSING_KEY) // P8 9.4
    if ((state.read.failedOpenings[ByteString(segmentKey)] ?: 0) >= MAX_FAILED_OPENINGS) { // P8-37
        state.find(frame.position, "exceeds_capacity", "failed_openings", MAX_FAILED_OPENINGS.toULong())
        return SealedOutcome(SealedReason.EXCEEDS_CAPACITY)
    }
    val entry = state.table[index]
    val associated = CborOut.encode(listOf(state.header.bytes, entry.keyId.bytes, entry.context.bytes, index.toLong(), ordinal.toLong()))
    val offset = state.items[frame.position].offset
    val replayKey = OpeningInput(ByteString(segmentKey), ByteString(associated))
    val attempt = replayed(state.read.replay, offset, replayKey) {
        state.read.budget.debit(CRYPTOGRAPHIC, SEALED_OPENING, "sealed_opening", primitiveCharge(OPENING_CHARGE, ciphertextSize))
        val (aeadKey, commitKey) = deriveSealKeys(segmentKey)
        val plain = openGcmSiv(aeadKey, sv.copyOfRange(0, SIV_NONCE.toLong()), envelope.storedPayload.bytes, associated)
        when {
            plain == null -> OpenedBytes(null, "aead")
            !MessageDigest.isEqual(hmac(commitKey, associated, plain), sv.toByteArray()) -> OpenedBytes(null, "commitment")
            else -> OpenedBytes(plain, null)
        }
    }
    if (attempt.failure != null) {
        countFailedOpening(state, segmentKey)
        state.find(frame.position, "seal_failed", attempt.failure)
        return damagedPayload(state, frame.position)
    }
    return inner(frame, checkNotNull(attempt.plain), state, ordinal, index)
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

/**
 * A `sealed_inner` that passes P8-32. [known] is whether the reader holds its type. [compressed] is whether its storage is
 * `stored_compressed`; [codec] is null for `stored_plain`, and the tag itself where a segment above the reader's version uses
 * a storage tag that the reader does not hold (P2-60).
 */
private class InnerRecord(val type: ULong, val known: Boolean, val content: WireBytes, val compressed: Boolean, val fields: InnerFields) {
    val snapshot: Boolean get() = known && type == SEALED_SNAPSHOT
}

/** Reads `sealed_storage` (P8 6.6): whether it is `stored_compressed`, and its codec for step 9. */
private fun sealedStorage(decoder: Decoder, versions: RegistryVersions): Pair<Boolean, ULong?> {
    val start = decoder.offset
    val size = decoder.array()
    if (size == 0uL) decoder.fail(WireReason.WRONG_LENGTH, start) // a variant written as the empty array (P1 1.4)
    val at = decoder.offset
    val tag = decoder.uint(minimum = 1uL, reason = WireReason.UNREGISTERED_VALUE)
    if (tag == STORED_REFERENCE && versions.reader >= 3uL) decoder.fail(WireReason.FORBIDDEN_COMBINATION, at) // P8-32
    if (tag > STORED_COMPRESSED) {
        if (!versions.newer) decoder.fail(WireReason.UNREGISTERED_VALUE, at)
        var left = size - 1uL
        while (left > 0uL) {
            decoder.closedItem()
            left -= 1uL
        }
        return false to tag
    }
    if (size != tag) decoder.fail(WireReason.WRONG_LENGTH, start)
    if (tag != STORED_COMPRESSED) return false to null
    return true to decoder.uint(1uL, if (versions.newer) UINT_MAX else ZSTD_CODEC, WireReason.UNREGISTERED_VALUE)
}

private const val STORED_COMPRESSED = 2uL

/**
 * Reads `sealed_inner` in the order of its bytes; the first violation throws. The shape of the content record is judged here
 * and its values at step 10, as for a clear frame. In a segment above the reader's version an inner type that the reader does
 * not hold is judged at step 10 (P8-33), and its content is any item.
 */
private fun innerRecord(plain: WireBytes, versions: RegistryVersions): InnerRecord {
    val decoder = Decoder(plain, 0)
    decoder.record(6)
    val at = decoder.offset
    val type = decoder.uint(minimum = 1uL, reason = WireReason.UNREGISTERED_VALUE)
    val known = type <= SEALED_MEMBERS || (type == SEALED_SNAPSHOT && versions.reader >= 3uL)
    if (known && type == SEALED_SNAPSHOT && versions.registry < 3uL) decoder.fail(WireReason.FORBIDDEN_COMBINATION, at) // P2-57
    if (!known && !versions.newer) decoder.fail(WireReason.UNREGISTERED_VALUE, at)
    val start = decoder.offset
    when {
        !known -> decoder.closedItem()
        type == SEALED_MEMBERS -> {
            decoder.record(2)
            repeat(2) { decoder.uint() }
        }
        else -> checkContent(decoder, INNER_FRAME_TYPES.getValue(type), lastFrameType(versions.reader))
    }
    val content = plain.slice(start, decoder.offset)
    val length = decoder.uint()
    val digest = decoder.byteView(DIGEST)
    val (compressed, codec) = sealedStorage(decoder, versions)
    return InnerRecord(type, known, content, compressed, InnerFields(decoder.byteView(), length, digest, codec))
}

private fun memberMalformed(frame: WireFrame, state: SealedOpening, reason: String): SealedOutcome {
    malformed(frame, state, reason)
    return SealedOutcome(MemberOpened(null))
}

/** The ordinal and the key index of the sealed frame that holds a member index. */
private class MemberFrame(val ordinal: Int, val keyIndex: Int)

/**
 * Judges the values and the decoded payload of a sealed member index (P8 8.3, P8-43). The payload is the list of member
 * entries, `E` of it. The layout and the claims of the index are judged after the fold, from the frames of the segment
 * (P8-62, P8-44). The grammar names every item, none as deep as the nesting limit, so it fails before any item that a depth
 * refusal concerns (P1 6.3a, SHALLOW FINDINGS).
 */
private fun memberIndex(frame: WireFrame, state: SealedOpening, held: MemberFrame, content: WireBytes, decoded: WireBytes): SealedOutcome {
    val record = Decoder(content, 0)
    record.record(2)
    val first = record.uint()
    val count = record.uint()
    val decoder = Decoder(decoded, 0)
    val entries =
        try {
            decoder.list {
                decoder.record(3)
                MemberEntry(ByteString(decoder.bytes(DIGEST)), decoder.uint(), decoder.uint())
            }
        } catch (error: WireError) {
            return memberMalformed(frame, state, error.reason.text())
        }
    if (decoder.offset != decoded.size) return memberMalformed(frame, state, "wrong_length")
    if (count != entries.size.toULong()) return memberMalformed(frame, state, "inconsistent_counts") // P8-43
    if (first >= held.ordinal.toULong()) return memberMalformed(frame, state, "out_of_range") // P8-43
    if ((1 until entries.size).any { compareMemberEntries(entries[it - 1], entries[it]) >= 0 }) {
        return memberMalformed(frame, state, "unordered_or_repeated") // P8-43
    }
    return SealedOutcome(MemberOpened(MemberIndex(frame.position, held.ordinal, held.keyIndex, first, entries)))
}

/**
 * Refuses a sealed frame for the depth of its inner record or of its decoded inner payload (P8 7.2, DEPTH): the frame is
 * opaque with `exceeds_capacity`, its payload `unchecked`, and the finding stands at the sealed frame. No failed opening is
 * counted.
 */
private fun tooDeep(position: Int, state: SealedOpening): SealedOutcome {
    val count = NESTING_REFUSED_DEPTH.toULong()
    state.find(position, "exceeds_capacity", "nesting_depth", count)
    state.payloads[position] = PayloadCheck(PayloadState.UNCHECKED, null, PayloadReason.NESTING_DEPTH, count)
    return SealedOutcome(SealedReason.EXCEEDS_CAPACITY)
}

/**
 * Judges the padded plaintext (P8 6.5, 6.6, 7.2 steps 8 and 9) and makes the inner frame. Each violation is the frame's
 * `malformed_value` with the reason P1 gives. A depth refusal of the decoded inner payload is provisional: the fold settles it
 * where it takes the inner frame.
 */
@Suppress("CyclomaticComplexMethod", "ReturnCount")
private fun inner(frame: WireFrame, bytes: ByteArray, state: SealedOpening, ordinal: Int, keyIndex: Int): SealedOutcome {
    val plain = WireBytes.of(bytes)
    val limit = nestingLimitFor(state.versions.reader)
    var refusal: Long? = null
    val end =
        try {
            itemEnd(plain, 0, plain.size, limit)
        } catch (error: ItemFramingError) {
            // A plaintext that holds no complete item is of a wrong length, whatever stands before the fault (P8 7.2 step 8).
            if (error.reason != FramingReason.NESTING_DEPTH) return malformed(frame, state, "wrong_length")
            error.examinedEnd.also { refusal = it }
        }
    val inner =
        try {
            // Only the bytes before a refused item decide a violation (P1 6.3a, SHALLOW FINDINGS).
            innerRecord(plain.slice(0, end), state.versions)
        } catch (error: WireError) {
            val deep = refusal
            if (deep == null || error.offset < deep) return malformed(frame, state, error.reason.text())
            return tooDeep(frame.position, state)
        }
    // P8-32 judges the item before P8-31 judges the bytes after it (7.2 step 8).
    if (bytes.size != padme(end.toInt()) || (end.toInt() until bytes.size).any { bytes[it] != 0.toByte() }) return malformed(frame, state, "padding")
    val length = inner.fields.length
    if (inner.type == EXTERNAL_INNER && length != 0uL) return malformed(frame, state, "out_of_range") // P4-18, a field rule (7.2 step 8)
    // P1-35 and P8-66: neither an empty payload nor a snapshot is compressed.
    if (inner.compressed && (length == 0uL || inner.snapshot)) return malformed(frame, state, "forbidden_combination")
    val opened = innerPayload(frame, state, inner.fields)
    val decoded = opened.bytes ?: return opened.refusal!!
    state.openedTypes[frame.position] = inner.type
    // P8-33 at step 10: every inner type is critical, and the fold of the segment stops at the frame.
    if (!inner.known) return SealedOutcome(SealedReason.UNSUPPORTED_CRITICAL)
    if (inner.type == SEALED_MEMBERS) return memberIndex(frame, state, MemberFrame(ordinal, keyIndex), inner.content, decoded)
    val envelope = frame.envelope as Frame
    val frameType = INNER_FRAME_TYPES.getValue(inner.type)
    val folded =
        Frame(
            frameType = frameType,
            critical = true, // every inner type is critical (P8-33)
            transparent = false,
            content = ByteString(inner.content),
            decodedLength = length,
            payloadDigest = ByteString(inner.fields.digest),
            storage = null,
            storedPayload = ByteString(decoded),
            identifier = envelope.identifier,
            signatures = emptyList(),
            encodedSignaturesSize = 0,
            identityFields = envelope.identityFields,
            nextOffset = envelope.nextOffset,
        )
    val payload =
        if (limit != null && frameType in cborPayloadTypes && nestingRefusal(decoded) != null) {
            PayloadCheck(PayloadState.UNCHECKED, true, PayloadReason.NESTING_DEPTH, NESTING_REFUSED_DEPTH.toULong(), refused = ByteString(decoded))
        } else {
            PayloadCheck(PayloadState.VERIFIED, true, decoded = ByteString(decoded))
        }
    return SealedOutcome(WireFrame(frame.position, frameType, false, folded, frame.link, payload, frame.detached))
}
