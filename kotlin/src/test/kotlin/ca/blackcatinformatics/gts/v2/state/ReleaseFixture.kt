// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.state

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.v2.CborField
import ca.blackcatinformatics.gts.v2.PrefixRange
import ca.blackcatinformatics.gts.v2.openerIdentifier
import ca.blackcatinformatics.gts.v2.read.CborOut
import ca.blackcatinformatics.gts.v2.read.SegmentKey
import ca.blackcatinformatics.gts.v2.read.blake3Derive
import ca.blackcatinformatics.gts.v2.read.deriveSealKeys
import ca.blackcatinformatics.gts.v2.read.frameIdentifier
import ca.blackcatinformatics.gts.v2.read.padme
import ca.blackcatinformatics.gts.v2.read.payloadDigest
import ca.blackcatinformatics.gts.v2.read.unitDigest
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator
import org.bouncycastle.crypto.modes.GCMSIVBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner

/*
 * Fixture tooling for the P12 handoff tests: the writer of the sealed, signed release that carries state assets, and
 * the deterministic composite signer of the public fixture key. The shipped engine reads releases only.
 *
 * The release is one segment: a keys frame, one sealed pack of the assets, one sealed member index, one sealed terms
 * frame binding `urn:handoff:` names, one sealed bindings frame and a commit that carries a direct P6 signature.
 */

private const val NAMESPACE = "urn:handoff:"
private const val COMPOSITE = 2uL
private const val HEADER_SIZE = 11
private const val DIGEST_SIZE = 32
private val signaturePrefix = "CompositeAlgorithmSignatures2025".encodeToByteArray()
private val signatureLabel = "COMPSIG-MLDSA65-Ed25519-SHA512".encodeToByteArray()

/** The inner frame types of a sealed frame (P8 section 3.2). */
private const val TERMS = 1
private const val BINDINGS = 6
private const val PACK = 9
private const val MEMBERS = 10

private const val KEYS_FRAME = 17
private const val COMMIT_FRAME = 14
private const val SEALED_FRAME = 18

private fun concat(vararg parts: ByteArray): ByteArray = parts.fold(ByteArray(0)) { all, part -> all + part }

private fun sha512(message: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(message)

private fun fixedRandom(seed: ByteArray): SecureRandom =
    object : SecureRandom() {
        override fun nextBytes(bytes: ByteArray) {
            check(bytes.size == seed.size) { "the key generator draws one ${seed.size}-byte seed" }
            seed.copyInto(bytes)
        }
    }

/** Deterministic P6 composite signatures from a public 64-byte fixture seed split in P6 order. */
class FixtureCompositeKey(seed: ByteArray) {
    private val postQuantum: Pair<MLDSAPrivateKeyParameters, MLDSAPublicKeyParameters>
    private val classical: Ed25519PrivateKeyParameters

    init {
        require(seed.size == 2 * DIGEST_SIZE) { "composite fixture seed must be 64 bytes" }
        val generator = MLDSAKeyPairGenerator()
        generator.init(MLDSAKeyGenerationParameters(fixedRandom(seed.copyOfRange(0, DIGEST_SIZE)), MLDSAParameters.ml_dsa_65))
        val pair = generator.generateKeyPair()
        postQuantum = (pair.private as MLDSAPrivateKeyParameters) to (pair.public as MLDSAPublicKeyParameters)
        classical = Ed25519PrivateKeyParameters(seed.copyOfRange(DIGEST_SIZE, 2 * DIGEST_SIZE), 0)
    }

    fun publicBytes(): ByteArray = postQuantum.second.encoded + classical.generatePublicKey().encoded

    fun sign(message: ByteArray): ByteArray {
        val representative = concat(signaturePrefix, signatureLabel, byteArrayOf(0), sha512(message))
        val signer = MLDSASigner()
        signer.init(true, ParametersWithContext(postQuantum.first, signatureLabel))
        signer.update(representative, 0, representative.size)
        val edSigner = Ed25519Signer()
        edSigner.init(true, classical)
        edSigner.update(representative, 0, representative.size)
        return signer.generateSignature() + edSigner.generateSignature()
    }
}

/** The result of one release: the signed prefix, the release identifier and the pin of each asset. */
class WrittenRelease(val prefix: ByteArray, val release: ByteArray, val assets: Map<String, Pin>)

/** `H_ctx(signature_subject, E([algorithm, key_id, h0, frame_identifier]))` of P6 section 2. */
private fun signatureSubject(signer: ByteArray, opener: ByteArray, identifier: ByteArray): ByteArray {
    val subject = CborOut.encode(listOf(COMPOSITE, signer, opener, identifier))
    return blake3Derive("gts2 signature subject") { it.update(subject, 0, subject.size) }
}

private class Segment(private val key: SegmentKey, private val context: ByteArray, header: ByteArray) {
    val opener: ByteArray = openerIdentifier(CborField(header, 0, header.size), resync = false)
    var data: ByteArray = header
    private var previous: ByteArray = opener
    private val range = PrefixRange().also { it.push(ByteString(opener)) }
    var ordinal = 0

    fun root(): ByteArray = range.root()

    fun put(kind: Int, content: List<Any>, payload: ByteArray, sign: ((ByteArray) -> List<Any>)? = null): ByteArray {
        val fields =
            concat(
                CborOut.encode(kind),
                CborOut.encode(kind < COMMIT_FRAME || kind == SEALED_FRAME),
                CborOut.encode(false),
                CborOut.encode(content),
                CborOut.encode(payload.size),
                CborOut.encode(payloadDigest(payload)),
            )
        val identifier = frameIdentifier(previous, fields)
        val signatures = if (sign == null) emptyList() else listOf(sign(identifier))
        data =
            concat(
                data,
                byteArrayOf(0x8b.toByte()),
                CborOut.encode(2),
                fields,
                CborOut.encode(listOf(1)),
                CborOut.encode(payload),
                CborOut.encode(identifier),
                CborOut.encode(signatures),
            )
        previous = identifier
        range.push(ByteString(identifier))
        ordinal++
        return identifier
    }

    fun seal(inner: Int, content: List<Any>, payload: ByteArray) {
        val record = CborOut.encode(listOf(inner, content, payload.size, payloadDigest(payload), listOf(1), payload))
        val padded = record.copyOf(padme(record.size))
        val associated = CborOut.encode(listOf(opener, key.keyId.bytes, context, 0, ordinal))
        val (aead, commit) = deriveSealKeys(key.segmentKey.bytes)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(commit, "HmacSHA256"))
        mac.update(associated)
        mac.update(padded)
        val sv = mac.doFinal()
        val cipher = GCMSIVBlockCipher(AESEngine.newInstance())
        cipher.init(true, AEADParameters(KeyParameter(aead), 128, sv.copyOfRange(0, 12), associated))
        val out = ByteArray(cipher.getOutputSize(padded.size))
        val written = cipher.processBytes(padded, 0, padded.size, out, 0)
        val total = written + cipher.doFinal(out, written)
        put(SEALED_FRAME, listOf(0, ordinal, sv), out.copyOf(total))
    }
}

/**
 * Write one sealed release binding each asset under `urn:handoff:<name>`.
 *
 * `assets` lists names and complete P4 bodies in pack order. Each name is bound once to the unit digest of its
 * body. Equal bodies share one member. `header` is the opener of the segment, `context` the keys-frame context of
 * `key`, and `signer` the identifier of the publisher key that `sign` represents.
 */
@Suppress("LongParameterList")
fun writeRelease(
    assets: List<Pair<String, ByteArray>>,
    header: ByteArray,
    key: SegmentKey,
    context: ByteArray,
    signer: ByteArray,
    sign: (ByteArray) -> ByteArray,
): WrittenRelease {
    require(assets.isNotEmpty() && assets.map { it.first }.toSet().size == assets.size) { "assets need distinct names" }
    require(assets.none { it.second.isEmpty() }) { "empty asset" }
    val segment = Segment(key, context, header)
    segment.put(KEYS_FRAME, listOf(1, 0), CborOut.encode(listOf(listOf(listOf(key.keyId.bytes, 1, context)), emptyList<Any>())))
    val members = LinkedHashMap<ByteString, ByteArray>()
    for ((_, body) in assets) members.putIfAbsent(ByteString(unitDigest(body)), body)
    val digests = members.keys.toList()
    val bodies = members.values.toList()
    val directory = digests.zip(bodies).map { (digest, body) -> listOf(2, listOf(digest.bytes, listOf(1)), body.size) }
    val pack = segment.ordinal
    segment.seal(PACK, listOf(bodies.size, bodies.sumOf { it.size }), CborOut.encode(listOf(directory, concat(*bodies.toTypedArray()))))
    val entries =
        digests.mapIndexed { index, digest -> digest to index }
            .sortedWith { a, b -> java.util.Arrays.compareUnsigned(a.first.bytes, b.first.bytes) }
            .map { (digest, index) -> listOf(digest.bytes, pack, index) }
    segment.seal(MEMBERS, listOf(0, entries.size), CborOut.encode(entries))
    val texts = assets.map { (name, _) -> (NAMESPACE + name).encodeToByteArray() }
    val block = listOf(1, texts.map { 0 }, texts.map { it.size }, concat(*texts.toTypedArray()))
    segment.seal(TERMS, listOf(0, listOf(listOf(1, texts.size)), 2, 1), CborOut.encode(listOf(listOf(block), emptyList<Any>())))
    val bindings = assets.mapIndexed { index, (_, body) -> listOf(listOf(1, index), listOf(1, listOf(1, unitDigest(body)))) }
    segment.seal(BINDINGS, listOf(bindings.size), CborOut.encode(bindings))
    val release =
        segment.put(COMMIT_FRAME, listOf(segment.ordinal, segment.root()), ByteArray(0)) { identifier ->
            listOf(COMPOSITE, signer, sign(signatureSubject(signer, segment.opener, identifier)))
        }
    return WrittenRelease(segment.data, release, assets.associate { (name, body) -> name to Pin.of(body) })
}

/** The segment-key context of the keys frame that follows the opener of a prefix. */
fun keysContext(prefix: ByteArray, key: SegmentKey): ByteArray {
    val at = prefix.indices.firstOrNull { index -> prefix.copyOfRange(index, minOf(index + DIGEST_SIZE, prefix.size)).contentEquals(key.keyId.bytes) }
    check(at != null && prefix.copyOfRange(at + DIGEST_SIZE, at + DIGEST_SIZE + 3).contentEquals(byteArrayOf(1, 0x58, 0x20))) { "keys frame not found" }
    return prefix.copyOfRange(at + DIGEST_SIZE + 3, at + 2 * DIGEST_SIZE + 3)
}

/** The opener bytes of a prefix written by [writeRelease]. */
fun openerOf(prefix: ByteArray): ByteArray = prefix.copyOfRange(0, HEADER_SIZE)
