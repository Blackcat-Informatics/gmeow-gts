// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.v2.SignatureRecord
import ca.blackcatinformatics.gts.v2.keyIdentifier
import ca.blackcatinformatics.gts.v2.verifyPreparedSignature
import java.util.Arrays

/** GTS v2 signature subjects, verifier inputs, and P6 verification outcomes. */

enum class SignatureStatus {
    VALID,
    INVALID,
    UNVERIFIED,
    ;

    val text: String get() = name.lowercase()
}

enum class SignatureReason {
    UNKNOWN_SIGNATURE_ALGORITHM,
    KEY_NOT_HELD,
    KEY_MISMATCH,
    VALUE_LENGTH,
    COMPOSITE_CLASSICAL_FAILED,
    COMPOSITE_POST_QUANTUM_FAILED,
    ;

    val text: String get() = name.lowercase()

}

private const val DIGEST_SIZE = 32

private fun checkAlgorithm(algorithm: ULong) {
    require(algorithm >= 1uL) { "signature algorithm must be a positive uint" }
}

private fun checkDigest(value: ByteArray) {
    require(value.size == DIGEST_SIZE) { "signature identifiers must be 32-byte digests" }
}

/** A key the verifier can check a signature with: the `key_id` the caller files it under, its algorithm and its public key. */
data class HeldKey(val keyId: ByteString, val algorithm: ULong, val publicKey: ByteString) {
    init {
        checkDigest(keyId.bytes)
        checkAlgorithm(algorithm)
    }

    /** `E(held_key)`: the deterministic encoding `[key_id, algorithm, public_key]` that orders a set of held keys. */
    fun encoding(): ByteArray = CborOut.encode(listOf(keyId.bytes, algorithm, publicKey.bytes))
}

data class SignatureOutcome(val status: SignatureStatus, val reason: SignatureReason? = null)

/** Returns the length of a deterministic CBOR head that carries `argument`. */
private fun headLength(argument: ULong): Int =
    when {
        argument < 24uL -> 1
        argument < 256uL -> 2
        argument < 65536uL -> 3
        argument < 4294967296uL -> 5
        else -> 9
    }

/** Returns the length of the deterministic encoding of one trusted key entry. */
private fun trustedLength(key: ByteArray): Long = headLength(key.size.toULong()).toLong() + key.size

/**
 * Returns the length of the deterministic encoding of one held key entry `[key_id, algorithm,
 * public_key]`, computed from the typed fields so that no entry is encoded or copied to measure it.
 */
private fun heldLength(key: HeldKey): Long {
    val keyId = key.keyId.bytes.size
    val publicKey = key.publicKey.bytes.size
    return 1L + headLength(keyId.toULong()) + keyId + headLength(key.algorithm) + headLength(publicKey.toULong()) + publicKey
}

/** The tag-9 debits of the key inputs, charged to the budget of the read. */
private class Schedule(private val budget: WorkBudget?) {
    fun debit(item: String, units: Long) {
        budget?.debit(CRYPTOGRAPHIC, KEY_INPUT_VALIDATION, item, units)
    }

    fun order(size: Int, scanUnits: Long) {
        val passes = rounds(size.toLong()).toULong()
        // The scan sum is below 2^60: JVM lists and byte arrays both have Int-sized lengths.
        if (passes != 0uL && scanUnits.toULong() > ULong.MAX_VALUE / passes && budget != null) {
            budget.boundary(KEY_INPUT_VALIDATION)
            throw BudgetExhausted(BudgetRefusal(CRYPTOGRAPHIC, KEY_INPUT_VALIDATION))
        }
        budget?.debitUnsigned(CRYPTOGRAPHIC, KEY_INPUT_VALIDATION, "key_order", passes * scanUnits.toULong())
    }
}

/**
 * Takes a caller list entry by entry, debiting each before it is inspected. The scan charge of entry
 * `i` is `1 + ceil(k_i / 8)`, `k_i` the length of its deterministic encoding, which `length`
 * computes from the typed fields without encoding the entry. After the scan the list is debited its
 * ordering, `R(m)` times the sum of the scan charges (P7 2.2). A debit that the credit cannot cover
 * raises before the entry is copied, indexed or encoded.
 */
private fun <Entry> scan(entries: Iterable<Entry>, schedule: Schedule, length: (Entry) -> Long, freeze: (Entry) -> Entry): List<Entry> {
    val taken = ArrayList<Entry>()
    var total = 0L
    for (entry in entries) {
        val charge = 1 + blocks(length(entry))
        schedule.debit("key_scan", charge)
        total += charge
        taken.add(freeze(entry))
    }
    schedule.order(taken.size, total)
    return taken
}

private fun chargeOf(table: Map<Int, Long>, algorithm: ULong): Long? =
    if (algorithm <= Int.MAX_VALUE.toULong()) table[algorithm.toInt()] else null

private fun HeldKey.frozen() = HeldKey(ByteString(keyId.bytes.copyOf()), algorithm, ByteString(publicKey.bytes.copyOf()))

/** The verifier's immutable snapshot of its admitted key sets (P7-38). */
class AdmittedKeys internal constructor(private val trusted: List<ByteArray>, private val held: List<HeldKey>) {
    val trustedKeys: List<ByteArray> get() = trusted.map { it.copyOf() }
    val heldKeys: List<HeldKey> get() = held.map { it.frozen() }
    internal fun record(): List<Any?> = listOf(trustedKeys, held.map { listOf(it.keyId.bytes.copyOf(), it.algorithm, it.publicKey.bytes.copyOf()) })
}

/** Verifies P6 signatures against caller-supplied held and trusted key sets. */
class SignatureVerifier(
    heldKeys: Iterable<HeldKey> = emptyList(),
    trustedKeys: Iterable<ByteArray> = emptyList(),
    budget: WorkBudget? = null,
) {
    /** The held keys as a set, ordered by their encoding. */
    val heldKeys: List<HeldKey> get() = inputs.heldKeys
    private val trustedIds: Set<ByteString>

    /** The trusted key identifiers as a set, in byte order. */
    val trustedKeys: List<ByteArray> get() = inputs.trustedKeys
    val inputs: AdmittedKeys
    private val knownIds: Set<ByteString>
    private val consistent = HashMap<Pair<ULong, ByteString>, ByteString>()

    /**
     * Canonicalizes the typed inputs of P6 3.3, debiting the schedule of tag 9. With a `budget` every
     * entry is debited before it is inspected, each list is debited its ordering before it is
     * ordered, and each held key of a performed algorithm is debited its identifier before it is
     * hashed (P7 2.2).
     */
    init {
        val schedule = Schedule(budget)
        val trusted = scan(trustedKeys, schedule, ::trustedLength) { it.copyOf() }
        for (keyId in trusted) checkDigest(keyId)
        val held = scan(heldKeys, schedule, ::heldLength, HeldKey::frozen)
        // The key ID has fixed width. CBOR uint headers and byte-string lengths are ordered by their unsigned value.
        val order = compareBy<HeldKey, ByteArray>(Arrays::compareUnsigned) { it.keyId.bytes }
            .thenBy { it.algorithm }.thenBy { it.publicKey.bytes.size }
            .thenComparator { a, b -> Arrays.compareUnsigned(a.publicKey.bytes, b.publicKey.bytes) }
        val orderedHeld = held.distinct().sortedWith(order)
        trustedIds = trusted.map { ByteString(it) }.toSet()
        val orderedTrusted = trustedIds.map { it.bytes }.sortedWith { left, right -> Arrays.compareUnsigned(left, right) }
        inputs = AdmittedKeys(orderedTrusted, orderedHeld)
        knownIds = orderedHeld.map { it.keyId }.toSet()
        for (key in orderedHeld) {
            // The reader does not perform an algorithm without a charge: nothing is hashed.
            val charge = chargeOf(KEY_IDENTIFIER_CHARGES, key.algorithm) ?: continue
            schedule.debit("held_key_identifier", charge + blocks(key.publicKey.bytes.size.toLong()))
            if (keyIdentifier(key.algorithm, key.publicKey.bytes).contentEquals(key.keyId.bytes)) {
                consistent.putIfAbsent(Pair(key.algorithm, key.keyId), key.publicKey)
            }
        }
    }

    fun trusts(keyId: ByteArray): Boolean = ByteString(keyId) in trustedIds

    /**
     * Decides the status of one decoded signature without consulting trust. With a `budget` the
     * verification is debited to the cryptographic credit at step 6, after the algorithm, key,
     * consistency and length steps pass and before the signature is checked.
     */
    fun verify(signature: Signature, opener: ByteArray, effectiveFrame: ByteArray, budget: WorkBudget? = null): SignatureOutcome {
        val algorithm = signature.algorithm
        val result = SignatureRecord(algorithm, signature.keyId.bytes, signature.value).verifyPreparedSignature(
            effectiveFrame, opener, signature.keyId in knownIds, consistent[algorithm to signature.keyId]?.bytes,
        ) { messageBytes ->
            budget?.debit(CRYPTOGRAPHIC, SIGNATURE_VERIFICATION, "signature", 64L + blocks(messageBytes.toLong()))
        }
        return SignatureOutcome(
            SignatureStatus.valueOf(result.status.name),
            result.reason?.let { SignatureReason.valueOf(it.uppercase()) },
        )
    }
}
