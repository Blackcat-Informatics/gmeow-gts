// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.state

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.v2.read.CborOut
import ca.blackcatinformatics.gts.v2.read.frameIdentifier
import ca.blackcatinformatics.gts.v2.read.openGcmSiv
import ca.blackcatinformatics.gts.v2.read.payloadDigest
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/* Fixed slot envelopes and private protection for P12 working files. */

private const val PAGE_FRAME_TYPE = 0x17
private const val PROTECTION_OVERHEAD = 80
private const val PAGE_QUANTUM = 256
private const val SALT_SIZE = 32
private const val TAG_SIZE = 32
private const val MATERIAL_SIZE = 76
private const val AEAD_KEY_END = 32
private const val NONCE_END = 44
private const val IDENTIFIER_SIZE = 32

/**
 * Atomic per-secret accounting in nonrollbackable host storage. Reservations survive failure. An implementation
 * denies an unknown, exhausted or unavailable counter before the key is used, by throwing [CapacityExceeded].
 * A successful open releases only its own reservation.
 */
interface KeyLedger {
    fun reserveEncryptions(count: Long)

    fun reserveFailedOpen()

    fun releaseSuccessfulOpen()
}

/** The key identifier and secret of one private page protection, with the ledger that accounts for the secret. */
class Protection(val keyId: ByteString, val secret: ByteArray, val ledger: KeyLedger) {
    init {
        octets(keyId)
        octets(ByteString(secret))
    }

    fun withLedger(replacement: KeyLedger): Protection = Protection(keyId, secret, replacement)

    fun withKeyId(replacement: ByteString): Protection = Protection(replacement, secret, ledger)

    fun withSecret(replacement: ByteArray): Protection = Protection(keyId, replacement, ledger)
}

/** The resources that a [Meter] charges. */
enum class Resource(val label: String) {
    READ("read"),
    WRITE("write"),
    HASHED("hashed"),
    CRYPTO("crypto"),
}

/** Maximum cumulative operation costs, in bytes or primitive calls. */
class Resources(val read: Long, val write: Long, val hashed: Long, val crypto: Long) {
    fun of(resource: Resource): Long =
        when (resource) {
            Resource.READ -> read
            Resource.WRITE -> write
            Resource.HASHED -> hashed
            Resource.CRYPTO -> crypto
        }
}

/** Cumulative operation costs against [limits]. A refused charge throws [CapacityExceeded] and changes nothing. */
class Meter(val limits: Resources) {
    private val totals = LongArray(Resource.entries.size)

    /** Successful protected opens and their protected payload bytes. */
    var opened: Long = 0
    var openedBytes: Long = 0

    val read: Long get() = used(Resource.READ)
    val write: Long get() = used(Resource.WRITE)
    val hashed: Long get() = used(Resource.HASHED)
    val crypto: Long get() = used(Resource.CRYPTO)

    fun used(resource: Resource): Long = totals[resource.ordinal]

    fun reserve(vararg amounts: Pair<Resource, Long>) = refuseOver(amounts)

    fun debit(vararg amounts: Pair<Resource, Long>) {
        refuseOver(amounts)
        for ((resource, amount) in amounts) totals[resource.ordinal] += amount
    }

    private fun refuseOver(amounts: Array<out Pair<Resource, Long>>) {
        for ((resource, amount) in amounts) {
            val total = used(resource) + amount
            if (total > limits.of(resource)) throw CapacityExceeded(resource.label, total)
        }
    }
}

/** What a slot's private protection holds: the opener and the keys of its open. */
class SlotContext(
    val opener: ByteArray,
    val release: ByteString,
    val definition: Pin,
    val revision: Int,
    val key: Protection?,
)

/** The clear page and the frame identifier of an opened slot. */
class OpenedSlot(val clear: ByteArray, val identifier: ByteArray)

private fun hmacSha256(key: ByteArray, vararg parts: ByteArray): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    for (part in parts) mac.update(part)
    return mac.doFinal()
}

/** HKDF-SHA256 of `length` bytes (at most 255 blocks). */
private fun hkdf(secret: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
    val prk = hmacSha256(salt, secret)
    var block = ByteArray(0)
    var output = ByteArray(0)
    var counter = 1
    while (output.size < length) {
        block = hmacSha256(prk, block, info, byteArrayOf(counter.toByte()))
        output += block
        counter += 1
    }
    return output.copyOf(length)
}

/** One fixed envelope of the working segment: its address, its frame shape and its protection. */
@Suppress("LongParameterList")
class Slot private constructor(
    val offset: Int,
    private val prefix: ByteArray,
    private val middle: ByteArray,
    val plainSize: Int,
    val size: Int,
    private val opener: ByteArray,
    private val aad: ByteArray,
) {
    val digestAt: Int get() = offset + prefix.size
    val payloadAt: Int get() = digestAt + DIGEST_BYTES + middle.size
    val idAt: Int get() = payloadAt + size + 2
    val end: Int get() = idAt + IDENTIFIER_SIZE + 1

    fun checkShape(raw: ByteArray) {
        admit(sameAt(raw, offset, prefix))
        admit(sameAt(raw, digestAt + DIGEST_BYTES, middle))
        admit(sameAt(raw, idAt - 2, byteArrayOf(0x58, 0x20)))
        admit(sameAt(raw, end - 1, byteArrayOf(0x80.toByte())))
    }

    private val hashCost: Long get() = size + 35L + prefix.size - 2 + 32

    private val protectionCost: Long
        get() =
            if (aad.isEmpty()) {
                0L
            } else {
                32L + 3 * (aad.size + 1) + 64 + aad.size + size - 80 + aad.size + size - 32
            }

    private fun identity(stored: ByteArray, meter: Meter): Pair<ByteArray, ByteArray> {
        meter.debit(Resource.HASHED to hashCost, Resource.CRYPTO to 2L)
        val digest = payloadDigest(stored)
        return digest to frameIdentifier(opener, prefix.copyOfRange(2, prefix.size) + digest)
    }

    /**
     * Opens the slot. Returns null only for a failed integrity check, never for a denied read.
     * Throws [CapacityExceeded] when the meter or the key ledger refuses.
     */
    fun open(raw: ByteArray, key: Protection?, meter: Meter): OpenedSlot? {
        val stored = raw.copyOfRange(payloadAt, idAt - 2)
        val (digest, identifier) = identity(stored, meter)
        if (!sameAt(raw, digestAt, digest) || !sameAt(raw, idAt, identifier)) return null
        if (key == null) {
            admit(aad.isEmpty())
            return OpenedSlot(stored, identifier)
        }
        admit(aad.isNotEmpty())
        meter.reserve(Resource.CRYPTO to 6L, Resource.HASHED to protectionCost)
        key.ledger.reserveFailedOpen()
        meter.debit(Resource.CRYPTO to 4L, Resource.HASHED to 32L + 3 * (aad.size + 1) + 64)
        val material = hkdf(key.secret, stored.copyOfRange(0, SALT_SIZE), aad, MATERIAL_SIZE)
        meter.debit(Resource.CRYPTO to 1L, Resource.HASHED to aad.size + size - 32L)
        val tag = hmacSha256(material.copyOfRange(NONCE_END, MATERIAL_SIZE), aad, stored.copyOfRange(0, stored.size - TAG_SIZE))
        if (!MessageDigest.isEqual(tag, stored.copyOfRange(stored.size - TAG_SIZE, stored.size))) return null
        meter.debit(Resource.CRYPTO to 1L, Resource.HASHED to aad.size + size - 80L)
        val clear =
            openGcmSiv(
                material.copyOfRange(0, AEAD_KEY_END),
                material.copyOfRange(AEAD_KEY_END, NONCE_END),
                stored.copyOfRange(SALT_SIZE, stored.size - TAG_SIZE),
                aad,
            ) ?: return null
        if (clear.copyOfRange(plainSize, clear.size).any { it != 0.toByte() }) return null
        key.ledger.releaseSuccessfulOpen()
        meter.opened += 1
        meter.openedBytes += size
        return OpenedSlot(clear.copyOf(plainSize), identifier)
    }

    companion object {
        private const val DIGEST_BYTES = 32

        fun at(offset: Int, context: SlotContext, bank: Int, index: Int, plainSize: Int): Slot {
            val key = context.key
            val size = if (key == null) plainSize else (plainSize + PAGE_QUANTUM - 1) / PAGE_QUANTUM * PAGE_QUANTUM + PROTECTION_OVERHEAD
            val content =
                listOf(
                    context.revision,
                    context.release.bytes,
                    listOf(listOf(1, context.definition.digest.bytes), context.definition.size),
                    bank,
                    index,
                    size,
                )
            val head = CborOut.encode(size)
            val prefix =
                byteArrayOf(0x8b.toByte(), 0x02, PAGE_FRAME_TYPE.toByte(), 0xf4.toByte(), 0xf5.toByte()) +
                    CborOut.encode(content) + head + byteArrayOf(0x58, 0x20)
            val middle = byteArrayOf(0x81.toByte(), 0x01, (head[0].toInt() or 0x40).toByte()) + head.copyOfRange(1, head.size)
            val aad =
                if (key == null) ByteArray(0) else CborOut.encode(listOf("gts2 private page", context.opener, content, key.keyId.bytes))
            return Slot(offset, prefix, middle, plainSize, size, context.opener, aad)
        }
    }
}

internal fun sameAt(raw: ByteArray, at: Int, expected: ByteArray): Boolean {
    if (at < 0 || at + expected.size > raw.size) return false
    for (index in expected.indices) if (raw[at + index] != expected[index]) return false
    return true
}
