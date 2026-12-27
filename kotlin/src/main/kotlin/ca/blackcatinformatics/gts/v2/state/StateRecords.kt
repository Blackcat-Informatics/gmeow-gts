// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.state

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.v2.read.CborOut
import ca.blackcatinformatics.gts.v2.read.Decoder
import ca.blackcatinformatics.gts.v2.read.WireError
import ca.blackcatinformatics.gts.v2.read.octet
import ca.blackcatinformatics.gts.v2.read.unitDigest

/*
 * P12 deterministic records and the failures of working state.
 *
 * A decoded record is a tree of `ULong`, `Long` (a negative integer), `Boolean`, [ByteString], `String` and
 * `List<Any>`. No other value occurs, so structural equality is equality of the deterministic encodings.
 */

/** An invalid state field, record, image or release. */
open class InvalidState(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/** A definition that does not continue its admitted predecessor. */
class InvalidContinuation(message: String, cause: Throwable? = null) : InvalidState(message, cause)

/** A migration record that does not bind the admitted predecessor pins. */
class InvalidMigration(message: String, cause: Throwable? = null) : InvalidState(message, cause)

/** Layout arithmetic that leaves the unsigned 64-bit range (P12 section 1). */
class StateOverflow(message: String) : InvalidState(message)

/** An operation outside the supported view. */
class UnsupportedState(message: String) : RuntimeException(message)

/** The page key is not the one the definition names, so the content stays opaque. */
class OpaqueState(message: String) : RuntimeException(message)

/** A working extent that is shorter than the layout requires. */
class IncompleteExtent(message: String) : RuntimeException(message)

/** A host input or output failure. */
open class StateIoFailure(message: String, cause: Throwable? = null) : RuntimeException(message, cause)

/** Durability or publication is uncertain. Retry in recovery-only mode. */
class Indeterminate(message: String, cause: Throwable? = null) : StateIoFailure(message, cause)

/**
 * A charge that a ceiling refuses. `resource` is null for a refusal that names no resource, which the verifier does
 * not report as a capacity outcome. `requested` is the cumulative total that the refused charge asked for.
 */
class CapacityExceeded(val resource: String?, val requested: Long, cause: Throwable? = null) :
    RuntimeException("capacity ${resource ?: "unnamed"} $requested", cause)

internal const val MAX_RECORD = 1 shl 20
internal const val MAX_ENTRIES = 4096
private const val MAX_DEPTH = 32

internal fun admit(condition: Boolean) {
    if (!condition) throw InvalidState("invalid state record")
}

internal fun number(value: Any?, maximum: ULong = ULong.MAX_VALUE): ULong {
    admit(value is ULong && value <= maximum)
    return value as ULong
}

internal fun octets(value: Any?, size: Int = 32): ByteString {
    admit(value is ByteString && value.bytes.size == size)
    return value as ByteString
}

internal fun label(value: Any?): String {
    admit(value is String)
    val text = value as String
    val length = text.encodeToByteArray().size
    admit(length in 1..255)
    return text
}

@Suppress("UNCHECKED_CAST")
internal fun fields(value: Any?, size: Int): List<Any> {
    admit(value is List<*> && value.size == size)
    return value as List<Any>
}

/** Refuses a count above a ceiling of P12 section 1 as a capacity. */
internal fun within(resource: String, count: ULong, ceiling: Int) {
    if (count > ceiling.toULong()) throw CapacityExceeded(resource, minOf(count, Long.MAX_VALUE.toULong()).toLong())
}

/**
 * The list of a record that P12 section 1 limits to 4096 entries. `member` is the place of the list in the record,
 * or null when the record itself is the list.
 */
internal enum class LimitedList(val resource: String, val member: Int?) {
    FIELDS("fields", null),
    PAGES("pages", 7),
}

/** Judges the count of a limited list from its head, before any of its entries. */
private fun checkCount(raw: ByteArray, list: LimitedList) {
    val decoder = Decoder(raw, 0)
    var count = decoder.array()
    if (list.member != null) {
        admit(count > list.member.toULong())
        repeat(list.member) { decoder.closedItem() }
        count = decoder.array()
    }
    within(list.resource, count, MAX_ENTRIES)
}

/**
 * Admits a complete P1 record without accepting CBOR tags or trailing data. `limited` is the list of the record that
 * has a ceiling. It throws [CapacityExceeded] when the record or that list exceeds its ceiling of P12 section 1.
 */
@Suppress("UNCHECKED_CAST")
internal fun record(raw: ByteArray, limited: LimitedList? = null): List<Any> {
    admit(raw.isNotEmpty())
    within("record_bytes", raw.size.toULong(), MAX_RECORD)
    val value =
        try {
            limited?.let { checkCount(raw, it) }
            val checker = Decoder(raw, 0)
            checker.closedItem()
            admit(checker.offset == raw.size.toLong())
            val reader = Decoder(raw, 0)
            readValue(reader, 0)
        } catch (failure: WireError) {
            throw InvalidState("invalid P1 encoding", failure)
        }
    admit(value is List<*>)
    return value as List<Any>
}

private fun readValue(decoder: Decoder, depth: Int): Any {
    admit(depth <= MAX_DEPTH)
    val major = decoder.data.octet(decoder.offset) ushr 5
    return when (major) {
        0 -> decoder.head(0)
        1 -> {
            val argument = decoder.head(1)
            admit(argument <= Long.MAX_VALUE.toULong())
            -1L - argument.toLong()
        }
        2 -> ByteString(decoder.byteView())
        3 -> decoder.textValue()
        4 -> {
            val count = decoder.array()
            val items = ArrayList<Any>()
            var done = 0uL
            while (done < count) {
                items.add(readValue(decoder, depth + 1))
                done += 1uL
            }
            items
        }
        else -> decoder.boolean()
    }
}

/** The encoding of a decoded value, or of a list that mixes decoded values with byte arrays and integers. */
internal fun encodeValue(value: Any?): ByteArray = CborOut.encode(plain(value))

private fun plain(value: Any?): Any? =
    when (value) {
        is ByteString -> value.bytes
        is List<*> -> value.map { plain(it) }
        else -> value
    }

/** A content name of P4: the digest and the length of a member. */
class Pin(val digest: ByteString, val size: ULong) {
    init {
        octets(digest)
    }

    /** The decoded form of `[[1, digest], size]`. */
    fun value(): List<Any> = listOf(listOf(1uL, digest), size)

    override fun equals(other: Any?): Boolean = other is Pin && digest == other.digest && size == other.size

    override fun hashCode(): Int = digest.hashCode() * 31 + size.hashCode()

    companion object {
        fun parse(value: Any?): Pin {
            val (name, size) = fields(value, 2)
            val (algorithm, digest) = fields(name, 2)
            admit(number(algorithm) == 1uL)
            return Pin(octets(digest), number(size))
        }

        fun of(body: ByteArray): Pin = Pin(ByteString(unitDigest(body)), body.size.toULong())
    }
}

/** Reads an `option`: `[1]` is absent and `[2, body]` is present. */
internal fun optional(value: Any?): Any? {
    if (value == listOf(1uL)) return null
    val (tag, body) = fields(value, 2)
    admit(number(tag) == 2uL)
    return body
}
