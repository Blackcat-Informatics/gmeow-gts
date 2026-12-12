// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import java.math.BigInteger

/**
 * Reads the first-generation source items used by P9 conversion.
 *
 * A source rule is one of 1, 2, 3, 4, 7, 8 and 12. The four capacity limits are uint64 values, so
 * the check that Python makes on construction cannot fail and is not ported.
 */

private val BASELINE = setOf("identity", "gzip", "zstd")
private val KINDS = setOf("terms", "quads", "reifies", "annot", "blob", "suppress", "snapshot", "meta", "index")
private val CODEC_CLASSES = setOf("encode", "compress", "encrypt")
private val PAYLOAD_LISTS = setOf("terms", "quads", "reifies", "annot")
private val UNAVAILABLE = LegacyCodec("", LegacyCodecClass.ENCODE)
private const val FIRST_GENERATION_MAGIC = "GTS1"
private const val SELF_DESCRIBE_TAG = 55799uL
private val TWO_64: BigInteger = BigInteger.ONE.shiftLeft(64)

/** The limits of one source read. */
data class SourceCapacity(
    val storedBytesPerFrame: ULong = 1uL shl 26,
    val decodedBytesPerFrame: ULong = 1uL shl 26,
    val decodedBytesPerRead: ULong = 1uL shl 36,
    val itemsPerRead: ULong = 1uL shl 26,
)

private val DEFAULT_SOURCE_CAPACITY = SourceCapacity()

/** The exact byte range of one item; `rule` is 4 for a torn terminal item and 2 for a damaged one. */
data class SourceBoundary(val offset: Int, val end: Int, val rule: Int? = null)

/** One observation of the source fold. */
data class SourceItem(
    val boundary: SourceBoundary,
    val envelope: MapValue,
    val header: Boolean = false,
    val kind: String? = null,
    val payload: Value = NullValue,
    val decodedSize: Long = 0,
    val rule: Int? = null,
    val exceedsCapacity: Boolean = false,
    val idHolds: Boolean = false,
)

/** Reports exact item ranges, including a terminal damaged or torn item. */
fun sourceBoundaries(data: ByteArray): Sequence<SourceBoundary> =
    sequence {
        var offset = 0
        while (offset < data.size) {
            val end =
                try {
                    itemEnd(data, offset)
                } catch (error: ItemFramingError) {
                    yield(SourceBoundary(offset, data.size, if (error.reason == FramingReason.TORN_TAIL) 4 else 2))
                    return@sequence
                }
            yield(SourceBoundary(offset, end))
            offset = end
        }
    }

private fun fields(item: Value): Map<String, Value> {
    val result = LinkedHashMap<String, Value>()
    if (item is MapValue) {
        for ((key, value) in item.entries) {
            if (key is TextValue) result[key.text] = value
        }
    }
    return result
}

private fun inUint64(value: BigInteger): Boolean = value.signum() >= 0 && value < TWO_64

private fun validCatalog(value: Value, dictionaries: Value): Boolean {
    if (value !is MapValue || dictionaries !is MapValue) return false
    val names = HashSet<String>()
    for ((name, data) in dictionaries.entries) {
        if (name !is TextValue || data !is BytesValue) return false
        names.add(name.text)
    }
    for ((key, entry) in value.entries) {
        val entryFields = fields(entry)
        val cls = entryFields["cls"]
        if (key !is IntValue ||
            !inUint64(key.value) ||
            entryFields["name"] !is TextValue ||
            cls !is TextValue ||
            cls.text !in CODEC_CLASSES
        ) {
            return false
        }
        if ("dct" in entryFields) {
            val reference = entryFields["dct"]
            if (reference !is TextValue || reference.text !in names) return false
        }
    }
    return true
}

private fun catalog(header: Map<String, Value>): Map<BigInteger, LegacyCodec> {
    val catalog = header["cat"]
    val dictionaries = fields(header["dct"] ?: NullValue)
    val codecs = HashMap<BigInteger, LegacyCodec>()
    if (catalog !is MapValue) return codecs
    for ((key, entry) in catalog.entries) {
        val entryFields = fields(entry)
        val name = entryFields["name"]
        val cls = entryFields["cls"]
        if (key !is IntValue || key.value.signum() < 0 || name !is TextValue) continue
        val kind =
            when ((cls as? TextValue)?.text) {
                "encrypt" -> LegacyCodecClass.ENCRYPT
                "compress" -> LegacyCodecClass.COMPRESS
                "encode" -> LegacyCodecClass.ENCODE
                else -> continue
            }
        var dictionary: ByteArray? = null
        if (name.text == "zstd" && "dct" in entryFields) {
            val tag = entryFields["dct"]
            val selected = if (tag is TextValue) dictionaries[tag.text] else null
            if (selected !is BytesValue) continue
            dictionary = selected.bytes
        }
        if (name.text in BASELINE || kind == LegacyCodecClass.ENCRYPT) {
            codecs[key.value] = LegacyCodec(name.text, kind, dictionary)
        }
    }
    return codecs
}

private fun indexHolds(payload: MapValue, identifiers: List<ByteArray>): Boolean {
    val indexFields = fields(payload)
    if ("count" !in indexFields) return "head" !in indexFields && "mmr" !in indexFields
    val count = indexFields["count"]
    if (count !is IntValue || count.value.signum() < 0 || count.value > BigInteger.valueOf(identifiers.size.toLong())) return false
    val covered = count.value.toInt()
    if (covered != 0 && "head" in indexFields) {
        val head = indexFields["head"]
        if (head !is BytesValue || !head.bytes.contentEquals(identifiers[covered - 1])) return false
    }
    if ("mmr" !in indexFields) return true
    val mmr = indexFields["mmr"]
    return mmr is BytesValue && mmr.bytes.contentEquals(legacyIndexRoot(identifiers.subList(0, covered)))
}

/** Measures the original bytes of a directly carried structured payload. */
private fun wirePayloadSize(data: ByteArray, offset: Int, envelope: MapValue): Int {
    var position = Math.toIntExact(readHead(WireBytes.of(data), offset.toLong(), offset.toLong()).end)
    var size = 0
    for ((key, _) in envelope.entries) {
        val start = itemEnd(data, position)
        position = itemEnd(data, start)
        if (key == TextValue("d")) size = position - start
    }
    return size
}

private fun plainPayloadShape(kind: String, value: Value, present: Boolean): Boolean {
    if (kind in PAYLOAD_LISTS) return value is ListValue
    if (kind == "snapshot" && value is MapValue) {
        val snapshot = fields(value)
        return PAYLOAD_LISTS.all { (snapshot[it] ?: ListValue.EMPTY) is ListValue } &&
            (snapshot["blobs"] ?: MapValue.EMPTY) is MapValue
    }
    if (kind == "snapshot" || kind == "index") return value is MapValue
    if (kind == "blob") return !present || value is BytesValue
    return true
}

/** A frame whose payload is read: the file, where the frame starts, its envelope, fields and kind. */
private class PayloadSource(
    val data: ByteArray,
    val start: Int,
    val envelope: MapValue,
    val frame: Map<String, Value>,
    val kind: String,
)

private class PayloadOutcome(val value: Value, val size: Long, val rule: Int?)

private fun payload(source: PayloadSource, codecs: Map<BigInteger, LegacyCodec>, limit: ULong): PayloadOutcome {
    val value = source.frame["d"] ?: NullValue
    val transforms = source.frame["x"] ?: ListValue.EMPTY
    if (transforms !is ListValue) return PayloadOutcome(NullValue, 0, 7)
    if (transforms.items.isEmpty()) {
        val size =
            if (value is BytesValue) {
                value.bytes.size
            } else {
                wirePayloadSize(source.data, source.start, source.envelope)
            }
        if (size.toULong() > limit) throw PayloadLimitError("decoded payload exceeds its byte budget")
        val rule = if (plainPayloadShape(source.kind, value, "d" in source.frame)) null else 8
        return PayloadOutcome(value, size.toLong(), rule)
    }
    val chain = transforms.items.map { ident -> if (ident is IntValue) codecs[ident.value] ?: UNAVAILABLE else UNAVAILABLE }
    val known = chain.all { it !== UNAVAILABLE && it.cls != LegacyCodecClass.ENCRYPT }
    val unreadable = PayloadOutcome(NullValue, 0, if (known) 8 else 7)
    if (value !is BytesValue) return unreadable
    val decoded =
        try {
            decodeLegacyChain(chain, value.bytes, limit)
        } catch (_: CodecUnavailableError) {
            return PayloadOutcome(NullValue, 0, 7)
        } catch (_: PayloadDecodeError) {
            return unreadable
        }
    if (source.kind == "blob") return PayloadOutcome(BytesValue(decoded), decoded.size.toLong(), null)
    val item =
        try {
            decodeLegacyItem(decoded)
        } catch (_: ItemFramingError) {
            return PayloadOutcome(NullValue, decoded.size.toLong(), 8)
        }
    val rule = if (item.end == decoded.size && plainPayloadShape(source.kind, item.value, true)) null else 8
    return PayloadOutcome(item.value, decoded.size.toLong(), rule)
}

private fun exceedsCapacity(boundary: SourceBoundary): SourceItem = SourceItem(boundary, MapValue.EMPTY, exceedsCapacity = true)

private fun validHeader(raw: Value, headerFields: Map<String, Value>): Boolean {
    val version = headerFields["v"]
    return headerFields["gts"] == TextValue(FIRST_GENERATION_MAGIC) &&
        version is IntValue &&
        version.value == BigInteger.ONE &&
        validCatalog(headerFields["cat"] ?: NullValue, headerFields["dct"] ?: MapValue.EMPTY) &&
        (raw !is TaggedValue || raw.number == SELF_DESCRIBE_TAG)
}

/** Yields bounded P9 item observations for the source fold. */
fun readSourceItems(data: ByteArray, capacity: SourceCapacity = DEFAULT_SOURCE_CAPACITY): Sequence<SourceItem> =
    sequence {
        var codecs: Map<BigInteger, LegacyCodec> = emptyMap()
        var previous: ByteArray? = null
        val identifiers = ArrayList<ByteArray>()
        var decodedTotal = 0L
        if (data.isEmpty()) {
            yield(SourceItem(SourceBoundary(0, 0), MapValue.EMPTY, rule = 1))
            return@sequence
        }
        for ((index, boundary) in sourceBoundaries(data).withIndex()) {
            val start = boundary.offset
            val end = boundary.end
            if (index.toULong() >= capacity.itemsPerRead || (end - start).toULong() > capacity.storedBytesPerFrame) {
                yield(exceedsCapacity(boundary))
                return@sequence
            }
            if (boundary.rule != null) {
                yield(SourceItem(boundary, MapValue.EMPTY, rule = boundary.rule))
                return@sequence
            }
            val raw = decodeFramedItem(data, start, end).value
            val item = if (raw is TaggedValue) raw.value else raw
            val itemFields = fields(item)
            val header = "gts" in itemFields && "t" !in itemFields
            if (header && item is MapValue) {
                val valid = validHeader(raw, itemFields)
                val rule = if (!valid) 1 else if (sourceIdMatches(item, header = true)) null else 3
                codecs = catalog(itemFields)
                previous = (itemFields["id"] as? BytesValue)?.bytes
                identifiers.clear()
                yield(SourceItem(boundary, item, header = true, rule = rule))
                continue
            }
            val kind = (itemFields["t"] as? TextValue)?.text
            if (raw !is MapValue || kind == null) {
                yield(SourceItem(boundary, MapValue.EMPTY, rule = if (index == 0) 1 else 2))
                continue
            }
            if (index == 0) {
                yield(SourceItem(boundary, raw, kind = kind, rule = 1))
                continue
            }
            val outcome =
                try {
                    payload(PayloadSource(data, start, raw, itemFields, kind), codecs, capacity.decodedBytesPerFrame)
                } catch (_: PayloadLimitError) {
                    yield(exceedsCapacity(boundary))
                    return@sequence
                }
            decodedTotal += outcome.size
            if (decodedTotal.toULong() > capacity.decodedBytesPerRead) {
                yield(exceedsCapacity(boundary))
                return@sequence
            }
            val idHolds = sourceIdMatches(raw)
            val prev = itemFields["prev"]
            var rule = outcome.rule
            val linked = previous
            if (!idHolds ||
                linked == null ||
                prev !is BytesValue ||
                !prev.bytes.contentEquals(linked) ||
                (kind == "index" && outcome.value is MapValue && !indexHolds(outcome.value, identifiers))
            ) {
                rule = 3
            } else if (rule == null && kind !in KINDS) {
                rule = 12
            }
            previous = (itemFields["id"] as? BytesValue)?.bytes
            identifiers.add(previous ?: ByteArray(0))
            yield(
                SourceItem(
                    boundary,
                    raw,
                    kind = kind,
                    payload = outcome.value,
                    decodedSize = outcome.size,
                    rule = rule,
                    idHolds = idHolds,
                ),
            )
        }
    }
