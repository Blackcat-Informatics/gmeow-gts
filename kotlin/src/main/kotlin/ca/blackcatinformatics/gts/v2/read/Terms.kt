// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import java.math.BigInteger

/** Term storage records, front coding and formed-byte capacity (P3 sections 1.5 and 2.1 to 2.5). */

private val BLOCK_SIZES = intArrayOf(4, 7, 2, 4, 6, 2, 3)
private const val OLDEST_SECOND = -62135596800L
private const val LATEST_SECOND = 253402300799L
private const val MAX_NANOSECOND = 999999999L
private const val XSD = "http://www.w3.org/2001/XMLSchema#"
private val VALUE_DATATYPES = listOf("boolean", "nonNegativeInteger", "integer", "dateTime", "hexBinary")
private val RANGE_LIMIT: BigInteger = BigInteger.ONE.shiftLeft(64)
private val SIGNED_MINIMUM: BigInteger = RANGE_LIMIT.negate()
private val SIGNED_MAXIMUM: BigInteger = RANGE_LIMIT.subtract(BigInteger.ONE)

enum class Direction {
    LTR,
    RTL,
    ;

    val text: String get() = name.lowercase()
}

/** The lexical form of a literal: inline text or a reference to a value declared elsewhere. */
sealed interface Lexical

/** The source of a typed value term: a typed value or a reference. */
sealed interface TypedSource

/** The digest and byte length of a value stored in a blob or value member. */
class ValueReference(val digest: ByteArray, val length: ULong) : Lexical, TypedSource {
    override fun equals(other: Any?): Boolean =
        other is ValueReference && length == other.length && digest.contentEquals(other.digest)

    override fun hashCode(): Int = 31 * digest.contentHashCode() + length.hashCode()

    override fun toString(): String = "ValueReference(${digest.joinToString("") { "%02x".format(it) }}, $length)"
}

/** Inline lexical octets of a literal. */
class InlineText(val text: ByteKey) : Lexical {
    constructor(bytes: ByteArray) : this(ByteKey(bytes))
    val bytes: ByteArray get() = text.bytes

    override fun equals(other: Any?): Boolean = other is InlineText && text == other.text

    override fun hashCode(): Int = text.hashCode()

    override fun toString(): String = "InlineText(${text.size} bytes)"
}

/** A term as stored on the wire. Term ids inside a term are `Int` and are cut as [clampTermId] describes. */
sealed interface WireTerm

class IriTerm(val octets: ByteKey) : WireTerm {
    constructor(text: ByteArray) : this(ByteKey(text))
    val text: ByteArray get() = octets.bytes

    override fun equals(other: Any?): Boolean = other is IriTerm && octets == other.octets

    override fun hashCode(): Int = octets.hashCode()

    override fun toString(): String = "IriTerm(${octets.size} bytes)"
}

class LiteralTerm private constructor(
    val lexical: Lexical,
    val datatype: Int?,
    val languageTag: ByteKey?,
    val direction: Direction?,
) : WireTerm {
    constructor(lexical: Lexical, datatype: Int? = null, language: String? = null, direction: Direction? = null) :
        this(lexical, datatype, language?.let { ByteKey(it.encodeToByteArray()) }, direction)

    val language: String? get() = languageTag?.bytes?.decodeToString()

    operator fun component1(): Lexical = lexical
    operator fun component2(): Int? = datatype
    operator fun component3(): String? = language
    operator fun component4(): Direction? = direction

    fun copy(lexical: Lexical = this.lexical, datatype: Int? = this.datatype, language: String? = this.language, direction: Direction? = this.direction): LiteralTerm =
        LiteralTerm(lexical, datatype, language, direction)

    override fun equals(other: Any?): Boolean = other is LiteralTerm && lexical == other.lexical && datatype == other.datatype &&
        languageTag == other.languageTag && direction == other.direction

    override fun hashCode(): Int = ((lexical.hashCode() * 31 + datatype.hashCode()) * 31 + languageTag.hashCode()) * 31 + direction.hashCode()

    companion object {
        internal fun withLanguage(lexical: Lexical, languageTag: ByteKey, direction: Direction?): LiteralTerm =
            LiteralTerm(lexical, null, languageTag, direction)
    }
}

class BlankTerm(val octets: ByteKey) : WireTerm {
    constructor(label: ByteArray) : this(ByteKey(label))
    val label: ByteArray get() = octets.bytes

    override fun equals(other: Any?): Boolean = other is BlankTerm && octets == other.octets
    override fun hashCode(): Int = octets.hashCode()
    override fun toString(): String = "BlankTerm(${octets.size} bytes)"
}

data class TripleTerm(val subject: Int, val predicate: Int, val obj: Int) : WireTerm

data class TimeValue(val seconds: Long, val nanoseconds: Int)

/**
 * A typed value. `value` is a [Boolean] (kind 1), a [ULong] (kind 2), a [BigInteger] from
 * `-2^64` to `2^64 - 1` (kind 3), a [TimeValue] (kind 4) or a [ByteArray] (kind 5).
 */
class TypedValue(val kind: Int, val value: Any) : TypedSource {
    override fun equals(other: Any?): Boolean {
        if (other !is TypedValue || kind != other.kind) return false
        if (kind != 5) return value == other.value
        val left = octetView() ?: return false
        val right = other.octetView() ?: return false
        return left.compareTo(right) == 0
    }

    override fun hashCode(): Int = 31 * kind + (if (value is ByteArray) value.contentHashCode() else value.hashCode())

    override fun toString(): String = "TypedValue($kind, ${if (value is ByteArray) "${value.size} bytes" else value})"

    fun resolvedLiteral(): TypedLiteral {
        if (kind == 5) return TypedLiteral(hexLexical(requireNotNull(octetView())), XSD_NS + "hexBinary")
        val (lexical, datatype) = literal()
        return TypedLiteral(lexical, datatype)
    }

    fun octetView(): WireBytes? = when (value) {
        is ByteArray -> WireBytes.of(value)
        is ByteKey -> value.view
        else -> null
    }

    /** Generates the lexical form and datatype of a P3 typed value. */
    fun literal(): Pair<String, String> {
        if (kind == 5) {
            val octets = requireNotNull(octetView()) { "typed octets required" }
            return hexLexical(octets).bytes.decodeToString() to XSD + VALUE_DATATYPES[4]
        }
        val encoded = valueRecord(this)
        val lexical =
            when (value) {
                is TimeValue -> isoDateTime(value)
                is Boolean -> if (value) "true" else "false"
                else -> encoded[1].toString()
            }
        return lexical to XSD + VALUE_DATATYPES[kind - 1]
    }
}

data class TypedValueTerm(val value: TypedSource) : WireTerm

private fun isoDateTime(value: TimeValue): String {
    val days = Math.floorDiv(value.seconds, 86400L)
    val second = Math.floorMod(value.seconds, 86400L)
    val shifted = days + 719468
    val era = Math.floorDiv(shifted, 146097L)
    val dayOfEra = shifted - era * 146097
    val yearOfEra = (dayOfEra - dayOfEra / 1460 + dayOfEra / 36524 - dayOfEra / 146096) / 365
    val dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100)
    val monthIndex = (5 * dayOfYear + 2) / 153
    val day = dayOfYear - (153 * monthIndex + 2) / 5 + 1
    val month = if (monthIndex < 10) monthIndex + 3 else monthIndex - 9
    val year = yearOfEra + era * 400 + (if (month <= 2) 1 else 0)
    val fraction = if (value.nanoseconds != 0) "." + "%09d".format(value.nanoseconds).trimEnd('0') else ""
    return "%04d-%02d-%02dT%02d:%02d:%02d".format(year, month, day, second / 3600, second / 60 % 60, second % 60) + fraction + "Z"
}

/** The terms of one frame: id base, restart group, whether the frame declares canonical order. */
data class DecodedTerms(
    val idBase: ULong,
    val restartGroup: ULong,
    val canonical: Boolean,
    val terms: List<WireTerm>,
)

/** The attempted formed-byte total after applying the uint bound. */
class FormedCapacityError(val count: ULong) : RuntimeException("total formed length refused at $count bytes")

/** Tracks front-coded prefixes copied across all frames of a read. */
class FormedBudget(private val limit: ULong) {
    var used = 0uL
        private set
    private var refused = false

    /** The totals of the limits of an honoured `hostile` mark over the frames of the scope being read (P7 2.1), or null. */
    var scope: FormedBudget? = null

    internal fun snapshot() = FormedBudget(limit).also { it.used = used; it.refused = refused }

    internal fun restore(saved: FormedBudget) {
        used = saved.used
        refused = saved.refused
    }

    /** Charges `length` bytes to the total of the read and then to that of `scope`; a total above its limit refuses this and every later charge. */
    fun charge(length: BigInteger) {
        chargeTotal(length)
        scope?.chargeTotal(length)
    }

    private fun chargeTotal(length: BigInteger) {
        val total = used.toBig().add(length)
        if (refused || total > limit.toBig()) {
            refused = true
            throw FormedCapacityError(if (total > SIGNED_MAXIMUM) UINT_MAX else total.toLong().toULong())
        }
        used = total.toLong().toULong()
    }
}

private fun contentError(reason: WireReason, offset: Long): WireError = ContentError(reason, offset)

private fun readRuns(
    decoder: Decoder,
    base: ULong,
    newer: Boolean,
    reserve: Boolean = false,
): List<Pair<ULong, ULong>> {
    val start = decoder.offset
    val size = decoder.array()
    if (size == 0uL) throw ContentError(WireReason.OUT_OF_RANGE, start)
    val runs = ArrayList<Pair<ULong, ULong>>()
    var done = 0uL
    while (done < size) {
        decoder.record(2)
        val offset = decoder.offset
        val kind =
            if (reserve && newer) {
                decoder.uint(minimum = 1uL, reason = WireReason.UNREGISTERED_VALUE)
            } else {
                contentCode(decoder, 7uL, newer)
            }
        if (runs.isNotEmpty() && runs.last().first == kind) throw ContentError(WireReason.NOT_DETERMINISTIC, offset)
        runs.add(kind to decoder.uint(minimum = 1uL))
        done += 1uL
    }
    var total = base.toBig()
    for ((_, count) in runs) total = total.add(count.toBig())
    if (total > RANGE_LIMIT) throw ContentError(WireReason.OUT_OF_RANGE, start)
    return runs
}

/** Reads the runs for ID reservation even when other frame fields fail; empty when they cannot be read. */
fun reservedTermRuns(content: WireBytes, expectedBase: ULong, newer: Boolean = false): List<Pair<ULong, ULong>> {
    try {
        val head = readHead(content, 0, 0)
        val count = head.argument
        if (head.major != 4 || (count != null && count < 2uL)) return emptyList()
        val runsAt = itemEnd(content, head.end)
        val decoder = Decoder(content, runsAt, ::contentError)
        return readRuns(decoder, expectedBase, newer, reserve = true)
    } catch (_: ContentError) {
        return emptyList()
    } catch (_: ItemFramingError) {
        return emptyList()
    }
}

/** Counts the IDs reserved by the runs field. */
fun reservedTermCount(content: ByteArray, expectedBase: ULong, newer: Boolean = false): BigInteger {
    var total = BigInteger.ZERO
    for ((_, count) in reservedTermRuns(WireBytes.of(content), expectedBase, newer)) total = total.add(count.toBig())
    return total
}

private fun <T> readArray(decoder: Decoder, read: () -> T): List<T> {
    val values = ArrayList<T>()
    val size = decoder.array()
    var done = 0uL
    while (done < size) {
        values.add(read())
        done += 1uL
    }
    return values
}

private class FrontCoding(val prefixes: List<ULong>, val lengths: List<ULong>, val suffixes: WireBytes) {
    fun expand(restart: ULong, offset: Long): List<WireBytes> {
        if (sumOrNull(lengths) != suffixes.size.toULong()) throw ContentError(WireReason.INCONSISTENT_COUNTS, offset)
        var previous = WireBytes.of(ByteArray(0))
        var start = 0L
        val texts = ArrayList<WireBytes>()
        for (index in prefixes.indices) {
            val prefix = prefixes[index]
            val length = lengths[index].toLong()
            if (index > 0 && prefix > previous.size.toULong()) throw ContentError(WireReason.OUT_OF_RANGE, offset)
            if (index.toULong() % restart == 0uL) {
                if (prefix != 0uL) throw ContentError(WireReason.FORBIDDEN_COMBINATION, offset)
            } else if (prefix < previous.size.toULong() && length != 0L && previous[prefix.toLong()] == suffixes[start]) {
                throw ContentError(WireReason.NOT_DETERMINISTIC, offset)
            }
            val end = start + length
            val suffix = suffixes.slice(start, end)
            val text = when {
                prefix == 0uL -> suffix
                length == 0L -> previous.slice(0, prefix.toLong())
                else -> WireBytes.join(listOf(previous.slice(0, prefix.toLong()), suffix))
            }
            texts.add(text)
            previous = text
            start = end
        }
        return texts
    }
}

private class Forms(val forms: List<ULong>, val datatypes: List<ULong>, val indexes: List<ULong>) {
    fun literals(lexical: List<Lexical>, languages: List<ByteKey>): List<WireTerm> {
        var datatypeAt = 0
        var indexAt = 0
        val terms = ArrayList<WireTerm>(lexical.size)
        for ((position, value) in lexical.withIndex()) {
            val form = forms[position]
            if (form == 1uL) {
                terms.add(LiteralTerm(value, datatype = datatypes[datatypeAt++].clampTermId()))
            } else {
                val direction =
                    when (form) {
                        3uL -> Direction.LTR
                        4uL -> Direction.RTL
                        else -> null
                    }
                terms.add(LiteralTerm.withLanguage(value, languages[indexes[indexAt++].toInt()], direction))
            }
        }
        return terms
    }
}

private class Block(
    val kind: Int,
    val offset: Long,
    val counts: List<Int>,
    val make: (List<WireBytes>, List<ByteKey>) -> List<WireTerm>,
    val front: FrontCoding? = null,
    val forms: Forms? = null,
) {
    fun checkCounts(expected: ULong) {
        if (counts.any { it.toULong() != expected }) throw ContentError(WireReason.INCONSISTENT_COUNTS, offset)
        if (forms != null) {
            val typed = forms.forms.count { it == 1uL }
            if (forms.datatypes.size != typed || forms.indexes.size.toULong() != expected - typed.toULong()) {
                throw ContentError(WireReason.INCONSISTENT_COUNTS, offset)
            }
        }
    }
}

internal fun readValue(decoder: Decoder, newer: Boolean): TypedValue {
    val offset = decoder.offset
    val size = decoder.array()
    if (size == 0uL) throw ContentError(WireReason.WRONG_LENGTH, offset)
    val kind = contentCode(decoder, 5uL, newer).toInt()
    if (size != (if (kind == 4) 3uL else 2uL)) throw ContentError(WireReason.WRONG_LENGTH, offset)
    val value: Any =
        when (kind) {
            1 -> decoder.boolean()
            2 -> decoder.uint()
            3 -> decoder.signedInteger().toBigInteger()
            4 -> {
                val secondsAt = decoder.offset
                val seconds = decoder.signedInteger().toBigInteger()
                if (seconds < BigInteger.valueOf(OLDEST_SECOND) || seconds > BigInteger.valueOf(LATEST_SECOND)) {
                    throw ContentError(WireReason.OUT_OF_RANGE, secondsAt)
                }
                TimeValue(seconds.toLong(), decoder.uint(maximum = MAX_NANOSECOND.toULong()).toInt())
            }
            else -> ByteKey(decoder.byteView())
        }
    return TypedValue(kind, value)
}

private fun readForms(decoder: Decoder, newer: Boolean): Forms =
    Forms(
        readArray(decoder) { contentCode(decoder, 4uL, newer) },
        readArray(decoder) { decoder.uint() },
        readArray(decoder) { decoder.uint() },
    )

private fun references(digests: List<ByteArray>, lengths: List<ULong>): List<ValueReference> =
    digests.indices.map { ValueReference(digests[it], lengths[it]) }

private fun readBlock(decoder: Decoder, newer: Boolean): Block {
    val offset = decoder.offset
    val size = decoder.array()
    if (size == 0uL) throw ContentError(WireReason.WRONG_LENGTH, offset)
    val kind = contentCode(decoder, 7uL, newer).toInt()
    if (size != BLOCK_SIZES[kind - 1].toULong()) throw ContentError(WireReason.WRONG_LENGTH, offset)
    if (kind == 1 || kind == 2) {
        val front = FrontCoding(readArray(decoder) { decoder.uint() }, readArray(decoder) { decoder.uint() }, decoder.byteView())
        val counts = listOf(front.prefixes.size, front.lengths.size)
        if (kind == 1) return Block(kind, offset, counts, { texts, _ -> texts.map { IriTerm(ByteKey(it)) } }, front)
        val forms = readForms(decoder, newer)
        return Block(
            kind,
            offset,
            counts + forms.forms.size,
            { texts, languages -> forms.literals(texts.map { InlineText(ByteKey(it)) }, languages) },
            front,
            forms,
        )
    }
    if (kind == 3) {
        val labels = readArray(decoder) { ByteKey(decoder.byteView()) }
        return Block(kind, offset, listOf(labels.size), { _, _ -> labels.map { BlankTerm(it) } })
    }
    if (kind == 4) {
        val subjects = readArray(decoder) { decoder.uint() }
        val predicates = readArray(decoder) { decoder.uint() }
        val objects = readArray(decoder) { decoder.uint() }
        return Block(
            kind,
            offset,
            listOf(subjects.size, predicates.size, objects.size),
            { _, _ -> subjects.indices.map { TripleTerm(subjects[it].clampTermId(), predicates[it].clampTermId(), objects[it].clampTermId()) } },
        )
    }
    if (kind == 6) {
        val values = readArray(decoder) { readValue(decoder, newer) }
        return Block(kind, offset, listOf(values.size), { _, _ -> values.map { TypedValueTerm(it) } })
    }
    val digests = readArray(decoder) { decoder.bytes(32) }
    val lengths = readArray(decoder) { decoder.uint() }
    val counts = listOf(digests.size, lengths.size)
    if (kind == 7) return Block(kind, offset, counts, { _, _ -> references(digests, lengths).map { TypedValueTerm(it) } })
    val forms = readForms(decoder, newer)
    return Block(
        kind,
        offset,
        counts + forms.forms.size,
        { _, languages -> forms.literals(references(digests, lengths), languages) },
        forms = forms,
    )
}

/**
 * Checks the content record of a `terms` frame in field order (P3 2.1) and returns its runs, whether it is canonical, and
 * its restart interval. Throws [ContentError] for an `id_base` other than [expectedBase] and for any other violation, or
 * [UnknownContentCode] for a code above the supported range in a segment [newer] than the reader's registry.
 */
internal fun termsRecord(content: WireBytes, expectedBase: ULong, newer: Boolean): TermsRecord {
    val record = Decoder(content, 0, ::contentError)
    record.record(4)
    val offset = record.offset
    if (record.uint() != expectedBase) throw ContentError(WireReason.INCONSISTENT_COUNTS, offset)
    val runs = readRuns(record, expectedBase, newer)
    val canonical = contentCode(record, 2uL, newer) == 1uL
    val restart = record.uint(minimum = 1uL)
    if (record.offset != record.data.size) throw ContentError(WireReason.WRONG_LENGTH, record.offset)
    return TermsRecord(runs, canonical, restart)
}

/** The values of a `terms` content record after its `id_base`: the runs, whether it is canonical, and the restart interval. */
internal class TermsRecord(val runs: List<Pair<ULong, ULong>>, val canonical: Boolean, val restart: ULong)

/**
 * Decodes the storage forms of a term frame after its wire checks. Reconstructed text octets are
 * kept for the dictionary's per-term checks. Pass a single [FormedBudget] across all term frames
 * of the read. Triple components and datatype ids at or above `Int.MAX_VALUE` are cut to it.
 */
fun decodeTerms(
    content: WireBytes,
    payload: WireBytes,
    expectedBase: ULong,
    budget: FormedBudget,
    newer: Boolean = false,
): DecodedTerms {
    val record = termsRecord(content, expectedBase, newer)
    val runs = record.runs
    val decoder = Decoder(payload, 0, ::contentError)
    decoder.record(2)
    val blocksAt = decoder.offset
    val blocks = readArray(decoder) { readBlock(decoder, newer) }
    val languagesAt = decoder.offset
    val languages = readArray(decoder) { decoder.textView() }
    if (decoder.offset != decoder.data.size) throw ContentError(WireReason.WRONG_LENGTH, decoder.offset)
    if (blocks.size.toULong() != runs.size.toULong()) throw ContentError(WireReason.INCONSISTENT_COUNTS, blocksAt)
    for ((block, run) in blocks.zip(runs)) block.checkCounts(run.second)
    for ((block, run) in blocks.zip(runs)) {
        if (block.kind.toULong() != run.first) throw ContentError(WireReason.FORBIDDEN_COMBINATION, block.offset)
    }

    var formed = BigInteger.ZERO
    for (block in blocks) {
        for (prefix in block.front?.prefixes ?: continue) formed = formed.add(prefix.toBig())
    }
    budget.charge(formed)
    val texts = blocks.map { it.front?.expand(record.restart, it.offset) ?: emptyList() }
    val used = LinkedHashSet<ULong>()
    for (block in blocks) {
        for (index in block.forms?.indexes ?: continue) {
            if (index >= languages.size.toULong()) throw ContentError(WireReason.OUT_OF_RANGE, block.offset)
            used.add(index)
        }
    }
    if (used.toList() != languages.indices.map { it.toULong() } || languages.toSet().size != languages.size) {
        throw ContentError(WireReason.NOT_DETERMINISTIC, languagesAt)
    }
    val terms = ArrayList<WireTerm>()
    for ((block, reconstructed) in blocks.zip(texts)) terms.addAll(block.make(reconstructed, languages))
    return DecodedTerms(expectedBase, record.restart, record.canonical, terms)
}

/** Returns the typed value as the content record `[kind, ...]`; throws [IllegalArgumentException] when it does not fit its kind. */
fun valueRecord(typed: TypedValue): List<Any> {
    val kind = typed.kind
    val value = typed.value
    if (kind == 1 && value is Boolean) return listOf(kind, value)
    if (kind == 2 && value is ULong) return listOf(kind, value)
    if (kind == 3 && value is BigInteger && value >= SIGNED_MINIMUM && value <= SIGNED_MAXIMUM) return listOf(kind, value)
    if (kind == 4 && value is TimeValue && value.seconds in OLDEST_SECOND..LATEST_SECOND && value.nanoseconds in 0..MAX_NANOSECOND.toInt()) {
        return listOf(kind, value.seconds, value.nanoseconds)
    }
    if (kind == 5) typed.octetView()?.let { return listOf(kind, it) }
    throw IllegalArgumentException("typed value does not match its kind and range")
}

/** Returns the registry code of the term's storage form (1 IRI, 2 literal, 3 blank, 4 triple, 5 referenced literal, 6 typed value, 7 referenced value). */
fun termKind(term: WireTerm): Int =
    when (term) {
        is IriTerm -> 1
        is LiteralTerm -> if (term.lexical is InlineText) 2 else 5
        is BlankTerm -> 3
        is TripleTerm -> 4
        is TypedValueTerm -> if (term.value is TypedValue) 6 else 7
    }

private fun checkedId(value: Int) {
    require(value >= 0) { "term field must be a uint" }
}

private fun encodeFront(texts: List<WireBytes>, restart: ULong): List<Any> {
    val prefixes = ArrayList<Long>()
    val suffixes = ArrayList<WireBytes>()
    var previous = WireBytes.of(ByteArray(0))
    for ((index, text) in texts.withIndex()) {
        require(validatedText(text) != null) { "front-coded text must be UTF-8" }
        val prefix = if (index.toULong() % restart == 0uL) 0L else previous.commonPrefix(text)
        prefixes.add(prefix)
        suffixes.add(text.slice(prefix, text.size))
        previous = text
    }
    return listOf(prefixes, suffixes.map { it.size }, WireBytes.join(suffixes))
}

private fun referenceFields(refs: List<ValueReference>): List<Any> {
    for (ref in refs) require(ref.digest.size == 32) { "value reference requires a 32-byte digest" }
    return listOf(refs.map { it.digest }, refs.map { it.length })
}

private fun encodeForms(terms: List<LiteralTerm>, base: ULong, languages: MutableMap<ByteKey, Int>): List<Any> {
    val forms = ArrayList<Int>()
    val datatypes = ArrayList<Int>()
    val indexes = ArrayList<Int>()
    for ((position, term) in terms.withIndex()) {
        val termId = base + position.toULong()
        val datatype = term.datatype
        if (datatype != null) {
            checkedId(datatype)
            require(term.languageTag == null && term.direction == null && datatype.toULong() < termId) {
                "a typed literal requires an earlier datatype ID"
            }
            forms.add(1)
            datatypes.add(datatype)
        } else {
            val language = requireNotNull(term.languageTag) { "a language literal requires a language and an optional direction" }
            forms.add(
                when (term.direction) {
                    null -> 2
                    Direction.LTR -> 3
                    Direction.RTL -> 4
                },
            )
            indexes.add(languages.getOrPut(language) { languages.size })
        }
    }
    return listOf(forms, datatypes, indexes)
}

private fun encodeBlock(
    kind: Int,
    terms: List<WireTerm>,
    base: ULong,
    restart: ULong,
    languages: MutableMap<ByteKey, Int>,
): List<Any> {
    when (kind) {
        1 -> return listOf(kind) + encodeFront(terms.filterIsInstance<IriTerm>().map { it.octets.view }, restart)
        2, 5 -> {
            val literals = terms.filterIsInstance<LiteralTerm>()
            val encoded =
                if (kind == 2) {
                    encodeFront(literals.map { (it.lexical as InlineText).text.view }, restart)
                } else {
                    referenceFields(literals.map { it.lexical as ValueReference })
                }
            return listOf(kind) + encoded + encodeForms(literals, base, languages)
        }
        3 -> return listOf(kind, terms.filterIsInstance<BlankTerm>().map { it.octets.view })
        4 -> {
            val triples = terms.filterIsInstance<TripleTerm>()
            for ((position, triple) in triples.withIndex()) {
                val termId = base + position.toULong()
                for (component in listOf(triple.subject, triple.predicate, triple.obj)) {
                    checkedId(component)
                    require(component.toULong() < termId) { "triple components must refer to earlier IDs" }
                }
            }
            return listOf(kind, triples.map { it.subject }, triples.map { it.predicate }, triples.map { it.obj })
        }
    }
    val values = terms.filterIsInstance<TypedValueTerm>().map { it.value }
    if (kind == 6) return listOf(kind, values.filterIsInstance<TypedValue>().map { valueRecord(it) })
    return listOf(kind) + referenceFields(values.filterIsInstance<ValueReference>())
}

/** A terms content record and its payload. */
class EncodedTerms private constructor(val content: List<Any>, private val body: ByteString) {
    constructor(content: List<Any>, payloadView: WireBytes) : this(content, ByteString(payloadView))
    constructor(content: List<Any>, payload: ByteArray) : this(content, ByteString(payload))
    val payloadView: WireBytes get() = body.view
    val payload: ByteArray get() = body.bytes
}

/** Returns a terms content record and payload in arrival order. Supply the earlier datatype and triple IDs from the same segment. */
fun encodeTerms(terms: List<WireTerm>, idBase: ULong = 0uL, restartGroup: ULong = 64uL): EncodedTerms =
    encodeTermsRecord(terms, idBase, restartGroup, canonical = false)

/** Returns a terms content record and payload that declare canonical order when `canonical`; the caller supplies dictionary order. */
fun encodeTermsRecord(terms: List<WireTerm>, idBase: ULong, restartGroup: ULong, canonical: Boolean): EncodedTerms {
    require(terms.isNotEmpty() && restartGroup != 0uL && idBase.toBig().add(BigInteger.valueOf(terms.size.toLong())) <= RANGE_LIMIT) {
        "terms require a positive restart group and uint IDs"
    }
    val runs = ArrayList<Any>()
    val blocks = ArrayList<Any>()
    val languages = LinkedHashMap<ByteKey, Int>()
    var base = idBase
    var start = 0
    while (start < terms.size) {
        val kind = termKind(terms[start])
        var end = start
        while (end < terms.size && termKind(terms[end]) == kind) end++
        val run = terms.subList(start, end)
        runs.add(listOf(kind, run.size))
        blocks.add(encodeBlock(kind, run, base, restartGroup, languages))
        base += run.size.toULong()
        start = end
    }
    return EncodedTerms(
        listOf(idBase, runs, if (canonical) 1 else 2, restartGroup),
        CborOut.encodeView(listOf(blocks, languages.keys.map(::Utf8Field))),
    )
}
