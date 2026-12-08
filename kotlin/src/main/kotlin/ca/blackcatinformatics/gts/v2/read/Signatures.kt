// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import java.security.MessageDigest
import java.util.Arrays
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.signers.MLDSASigner

/** GTS v2 signature subjects, verifier inputs, and P6 verification outcomes. */

enum class SignatureStatus {
    VALID,
    INVALID,
    UNVERIFIED,
    ;

    val text: String get() = name.lowercase()
}

enum class SignatureReason {
    NON_CANONICAL_SCALAR,
    SMALL_ORDER_KEY,
    SMALL_ORDER_NONCE,
    EQUATION_FAILED,
    UNKNOWN_SIGNATURE_ALGORITHM,
    KEY_NOT_HELD,
    KEY_MISMATCH,
    VALUE_LENGTH,
    COMPOSITE_CLASSICAL_FAILED,
    COMPOSITE_POST_QUANTUM_FAILED,
    ;

    val text: String get() = name.lowercase()

    companion object {
        fun of(error: Ed25519Error): SignatureReason = valueOf(error.name)
    }
}

private val KEY_LENGTHS: Map<ULong, Int> = mapOf(1uL to 32, 2uL to 1984)
private val VALUE_LENGTHS: Map<ULong, Int> = mapOf(1uL to 64, 2uL to 3373)
private val COMPOSITE_PREFIX = "CompositeAlgorithmSignatures2025".encodeToByteArray()
private val COMPOSITE_LABEL = "COMPSIG-MLDSA65-Ed25519-SHA512".encodeToByteArray()
private const val MLDSA_KEY_LEN = 1952
private const val MLDSA_VALUE_LEN = 3309
private const val DIGEST_SIZE = 32

private fun checkAlgorithm(algorithm: ULong) {
    require(algorithm >= 1uL) { "signature algorithm must be a positive uint" }
}

private fun checkDigest(value: ByteArray) {
    require(value.size == DIGEST_SIZE) { "signature identifiers must be 32-byte digests" }
}

/** Hashes the algorithm and the offered public key octets as a P6 key ID. */
fun keyIdentifier(algorithm: ULong, publicKey: ByteArray): ByteArray {
    checkAlgorithm(algorithm)
    val preimage = CborOut.encode(listOf(algorithm, publicKey))
    return blake3Derive("gts2 key id") { it.update(preimage, 0, preimage.size) }
}

/** Hashes the typed subject passed to either signature algorithm. */
fun signatureMessage(algorithm: ULong, keyId: ByteArray, opener: ByteArray, effectiveFrame: ByteArray): ByteArray {
    checkAlgorithm(algorithm)
    for (digest in listOf(keyId, opener, effectiveFrame)) checkDigest(digest)
    val subject = CborOut.encode(listOf(algorithm, keyId, opener, effectiveFrame))
    return blake3Derive("gts2 signature subject") { it.update(subject, 0, subject.size) }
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

private fun sha512(message: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(message)

private fun checkComposite(key: ByteArray, message: ByteArray, value: ByteArray): SignatureReason? {
    val representative = COMPOSITE_PREFIX + COMPOSITE_LABEL + byteArrayOf(0) + sha512(message)
    val classical = verifyEd25519(key.copyOfRange(MLDSA_KEY_LEN, key.size), representative, value.copyOfRange(MLDSA_VALUE_LEN, value.size))
    if (classical != null) return SignatureReason.COMPOSITE_CLASSICAL_FAILED
    val verifier = MLDSASigner()
    val parameters = MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, key.copyOfRange(0, MLDSA_KEY_LEN))
    verifier.init(false, ParametersWithContext(parameters, COMPOSITE_LABEL))
    verifier.update(representative, 0, representative.size)
    return if (verifier.verifySignature(value.copyOfRange(0, MLDSA_VALUE_LEN))) null else SignatureReason.COMPOSITE_POST_QUANTUM_FAILED
}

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
private fun trustedLength(key: ByteArray): Int = headLength(key.size.toULong()) + key.size

/**
 * Returns the length of the deterministic encoding of one held key entry `[key_id, algorithm,
 * public_key]`, computed from the typed fields so that no entry is encoded or copied to measure it.
 */
private fun heldLength(key: HeldKey): Int {
    val keyId = key.keyId.bytes.size
    val publicKey = key.publicKey.bytes.size
    return 1 + headLength(keyId.toULong()) + keyId + headLength(key.algorithm) + headLength(publicKey.toULong()) + publicKey
}

/** The tag-9 debits of the key inputs, charged to the budget of the read. */
private class Schedule(private val budget: WorkBudget?) {
    fun debit(item: String, units: Long) {
        budget?.debit(CRYPTOGRAPHIC, KEY_INPUT_VALIDATION, item, units)
    }
}

/**
 * Takes a caller list entry by entry, debiting each before it is inspected. The scan charge of entry
 * `i` is `1 + ceil(k_i / 8)`, `k_i` the length of its deterministic encoding, which `length`
 * computes from the typed fields without encoding the entry. After the scan the list is debited its
 * ordering, `R(m)` times the sum of the scan charges (P7 2.2). A debit that the credit cannot cover
 * raises before the entry is copied, indexed or encoded.
 */
private fun <Entry> scan(entries: Iterable<Entry>, schedule: Schedule, length: (Entry) -> Int): List<Entry> {
    val taken = ArrayList<Entry>()
    var total = 0L
    for (entry in entries) {
        val charge = 1 + blocks(length(entry).toLong())
        schedule.debit("key_scan", charge)
        total += charge
        taken.add(entry)
    }
    schedule.debit("key_order", rounds(taken.size.toLong()) * total)
    return taken
}

private fun chargeOf(table: Map<Int, Long>, algorithm: ULong): Long? =
    if (algorithm <= Int.MAX_VALUE.toULong()) table[algorithm.toInt()] else null

/** Verifies P6 signatures against caller-supplied held and trusted key sets. */
class SignatureVerifier(
    heldKeys: Iterable<HeldKey> = emptyList(),
    trustedKeys: Iterable<ByteArray> = emptyList(),
    budget: WorkBudget? = null,
) {
    /** The held keys as a set, ordered by their encoding. */
    val heldKeys: List<HeldKey>
    private val trustedIds: Set<ByteString>

    /** The trusted key identifiers as a set, in byte order. */
    val trustedKeys: List<ByteArray>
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
        val trusted = scan(trustedKeys, schedule, ::trustedLength)
        for (keyId in trusted) checkDigest(keyId)
        val held = scan(heldKeys, schedule, ::heldLength)
        this.heldKeys =
            held.distinct().map { it to it.encoding() }.sortedWith { left, right -> Arrays.compareUnsigned(left.second, right.second) }.map { it.first }
        trustedIds = trusted.map { ByteString(it) }.toSet()
        this.trustedKeys = trustedIds.map { it.bytes }.sortedWith { left, right -> Arrays.compareUnsigned(left, right) }
        knownIds = this.heldKeys.map { it.keyId }.toSet()
        for (key in this.heldKeys) {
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
        val value = signature.value.bytes
        val keyLength = KEY_LENGTHS[algorithm] ?: return SignatureOutcome(SignatureStatus.UNVERIFIED, SignatureReason.UNKNOWN_SIGNATURE_ALGORITHM)
        if (signature.keyId !in knownIds) return SignatureOutcome(SignatureStatus.UNVERIFIED, SignatureReason.KEY_NOT_HELD)
        val key = consistent[Pair(algorithm, signature.keyId)]?.bytes ?: return SignatureOutcome(SignatureStatus.INVALID, SignatureReason.KEY_MISMATCH)
        if (key.size != keyLength || value.size != VALUE_LENGTHS.getValue(algorithm)) {
            return SignatureOutcome(SignatureStatus.INVALID, SignatureReason.VALUE_LENGTH)
        }
        val message = signatureMessage(algorithm, signature.keyId.bytes, opener, effectiveFrame)
        if (budget != null) {
            val charge = chargeOf(SIGNATURE_CHARGES, algorithm) ?: error("a performed algorithm has a signature charge")
            budget.debit(CRYPTOGRAPHIC, SIGNATURE_VERIFICATION, "signature", charge + blocks(message.size.toLong()))
        }
        val reason =
            if (algorithm == 1uL) {
                verifyEd25519(key, message, value)?.let { SignatureReason.of(it) }
            } else {
                checkComposite(key, message, value)
            }
        return if (reason == null) SignatureOutcome(SignatureStatus.VALID) else SignatureOutcome(SignatureStatus.INVALID, reason)
    }
}
