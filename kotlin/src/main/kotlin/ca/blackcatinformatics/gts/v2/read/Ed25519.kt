// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

@file:Suppress("MatchingDeclarationName")

package ca.blackcatinformatics.gts.v2.read

import java.math.BigInteger
import java.security.MessageDigest

/** Evaluates the public Ed25519 verification equation required by P6 section 4.1. */

enum class Ed25519Error {
    NON_CANONICAL_SCALAR,
    SMALL_ORDER_KEY,
    SMALL_ORDER_NONCE,
    EQUATION_FAILED,
    ;

    val text: String get() = name.lowercase()
}

/** Extended twisted Edwards coordinates: `x = X/Z`, `y = Y/Z`, `x * y = T/Z`. */
private class EdwardsPoint(val x: BigInteger, val y: BigInteger, val z: BigInteger, val t: BigInteger)

private val P: BigInteger = BigInteger.ONE.shiftLeft(255) - BigInteger.valueOf(19)
private val L: BigInteger = BigInteger.ONE.shiftLeft(252) + BigInteger("27742317777372353535851937790883648493")
private val D: BigInteger = (BigInteger.valueOf(-121665) * BigInteger.valueOf(121666).modInverse(P)).mod(P)
private val SQRT_MINUS_ONE: BigInteger = BigInteger.TWO.modPow((P - BigInteger.ONE).shiftRight(2), P)
private val Y_MASK: BigInteger = BigInteger.ONE.shiftLeft(255) - BigInteger.ONE
private val IDENTITY = EdwardsPoint(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)
private val BASE: EdwardsPoint =
    BigInteger("15112221349535400772501151409588531511454012693041857206046113283949847762202").let { x ->
        val y = (BigInteger.valueOf(4) * BigInteger.valueOf(5).modInverse(P)).mod(P)
        EdwardsPoint(x, y, BigInteger.ONE, (x * y).mod(P))
    }
private val SMALL_ORDER: List<ByteArray> =
    listOf(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ).map { hex -> ByteArray(32) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() } }

private fun littleEndian(bytes: ByteArray): BigInteger = BigInteger(1, bytes.reversedArray())

/** The DECODING of P6 section 4.1 (RFC 8032 section 5.1.3), or null when it fails. */
private fun decodePoint(encoded: ByteArray): EdwardsPoint? {
    val number = littleEndian(encoded)
    val y = number.and(Y_MASK)
    val sign = number.testBit(255)
    if (y >= P) return null
    val yy = (y * y).mod(P)
    // For the Ed25519 constant d, -1/d is a non-square, so v cannot vanish.
    val v = (D * yy + BigInteger.ONE).mod(P)
    val square = ((yy - BigInteger.ONE) * v.modInverse(P)).mod(P)
    var x = square.modPow((P + BigInteger.valueOf(3)).shiftRight(3), P)
    if ((x * x).mod(P) != square) x = (x * SQRT_MINUS_ONE).mod(P)
    if ((x * x).mod(P) != square || (x.signum() == 0 && sign)) return null
    if (x.testBit(0) != sign) x = P - x
    return EdwardsPoint(x, y, BigInteger.ONE, (x * y).mod(P))
}

/** `ENC(P)`: the 32 little-endian bytes of `y + 2^255 * (x mod 2)`. */
private fun encodePoint(point: EdwardsPoint): ByteArray {
    val inverse = point.z.modInverse(P)
    val x = (point.x * inverse).mod(P)
    val y = (point.y * inverse).mod(P)
    val number = if (x.testBit(0)) y.setBit(255) else y
    val bigEndian = number.toByteArray()
    val out = ByteArray(32)
    for (index in 0 until minOf(32, bigEndian.size)) out[index] = bigEndian[bigEndian.size - 1 - index]
    return out
}

/** The complete addition of RFC 8032 section 5.1.4 in extended coordinates. */
private fun add(left: EdwardsPoint, right: EdwardsPoint): EdwardsPoint {
    val a = ((left.y - left.x) * (right.y - right.x)).mod(P)
    val b = ((left.y + left.x) * (right.y + right.x)).mod(P)
    val c = (BigInteger.TWO * D * left.t * right.t).mod(P)
    val d = (BigInteger.TWO * left.z * right.z).mod(P)
    val e = b - a
    val f = d - c
    val g = d + c
    val h = b + a
    return EdwardsPoint((e * f).mod(P), (g * h).mod(P), (f * g).mod(P), (e * h).mod(P))
}

private fun multiply(point: EdwardsPoint, scalar: BigInteger): EdwardsPoint {
    var result = IDENTITY
    var addend = point
    for (bit in 0 until scalar.bitLength()) {
        if (scalar.testBit(bit)) result = add(result, addend)
        addend = add(addend, addend)
    }
    return result
}

private fun sha512(vararg parts: ByteArray): ByteArray {
    val digest = MessageDigest.getInstance("SHA-512")
    parts.forEach(digest::update)
    return digest.digest()
}

/** Checks a length-validated public key (32 bytes) and signature (64 bytes) in P6 order; null means the signature holds. */
fun verifyEd25519(publicKey: ByteArray, message: ByteArray, value: ByteArray): Ed25519Error? {
    val nonce = value.copyOfRange(0, 32)
    val scalar = littleEndian(value.copyOfRange(32, value.size))
    if (scalar >= L) return Ed25519Error.NON_CANONICAL_SCALAR
    if (SMALL_ORDER.any { it.contentEquals(publicKey) }) return Ed25519Error.SMALL_ORDER_KEY
    if (SMALL_ORDER.any { it.contentEquals(nonce) }) return Ed25519Error.SMALL_ORDER_NONCE
    val key = decodePoint(publicKey) ?: return Ed25519Error.EQUATION_FAILED
    val challenge = littleEndian(sha512(nonce, publicKey, message)).mod(L)
    val scaled = multiply(key, challenge)
    val negated = EdwardsPoint((P - scaled.x).mod(P), scaled.y, scaled.z, (P - scaled.t).mod(P))
    val recovered = add(multiply(BASE, scalar), negated)
    return if (encodePoint(recovered).contentEquals(nonce)) null else Ed25519Error.EQUATION_FAILED
}
