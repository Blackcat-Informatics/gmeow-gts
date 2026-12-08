// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.math.BigInteger

/** Build the metadata graph and typed VALUES of P9 conversion. */

const val CONVERSION_NS = "https://w3id.org/gts/conversion#"
const val RDF_NS = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
private const val XSD_STRING = "http://www.w3.org/2001/XMLSchema#string"
val HEADER_FIELDS: Set<String> = setOf("gts", "v", "cat", "dct", "id", "prof", "layout", "meta")
private val CODEC_FIELDS = setOf("name", "cls", "dct", "p")

/** A source text that the conversion cannot preserve as text. */
class InvalidCarriedText : RuntimeException("carried source value contains invalid UTF-8")

private class Child(val subject: Int, val predicate: Int, val value: Value)

private fun carriedText(value: Value, field: String): String {
    if (value is InvalidText) throw InvalidCarriedText()
    require(value is TextValue) { "source $field must be text" }
    return value.text
}

private fun unsigned(number: ULong): BigInteger = BigInteger(number.toString())

/** Returns the codec entries of a source catalogue that hold fields beyond the registered ones. */
fun catalogExtensions(catalog: Value): MapValue {
    require(catalog is MapValue) { "source codec catalogue must be a map" }
    val found = ArrayList<Pair<Value, Value>>()
    for ((key, codec) in catalog.entries) {
        require(codec is MapValue) { "source codec entry must be a map" }
        val extras = extensions(codec, CODEC_FIELDS)
        if (extras.entries.isNotEmpty()) found.add(key to extras)
    }
    return MapValue(found)
}

/** Accumulates conversion vocabulary quads in a fresh named graph. */
class ConversionGraph(val pool: TermPool) {
    val rows: MutableSet<QuadRow> = LinkedHashSet()
    val values: MutableMap<Int, TypedValue> = LinkedHashMap()
    private var blankCount = 0
    val dataset: Int = blank()

    init {
        quad(dataset, RDF_NS + "type", iri(CONVERSION_NS + "Dataset"))
    }

    fun iri(text: String): Int = pool.intern(Iri(text))

    // Source blank scopes are nonnegative. Conversion vocabulary nodes use a separate scope so
    // no source term can become one of these nodes.
    fun blank(): Int {
        val node = pool.intern(Blank(-1, CborOut.encode(blankCount)))
        blankCount += 1
        return node
    }

    fun quad(subject: Int, predicate: String, objectId: Int) {
        rows.add(QuadRow(subject, iri(predicate), objectId, dataset))
    }

    fun literal(text: String, datatype: String = XSD_STRING): Int = pool.intern(TypedLiteral(text, datatype))

    fun typed(value: TypedValue): Int {
        val (lexical, datatype) = value.literal()
        val ref = literal(lexical, datatype)
        values[ref] = value
        return ref
    }

    private fun listTerm(items: List<Value>, pending: MutableList<Child>): Int {
        var node = iri(RDF_NS + "nil")
        for (item in items.asReversed()) {
            val cell = blank()
            quad(cell, RDF_NS + "rest", node)
            pending.add(Child(cell, iri(RDF_NS + "first"), item))
            node = cell
        }
        return node
    }

    private fun mapTerm(entries: List<Pair<Value, Value>>, pending: MutableList<Child>): Int {
        val node = blank()
        quad(node, RDF_NS + "type", iri(CONVERSION_NS + "Map"))
        val keyPredicate = iri(CONVERSION_NS + "key")
        val valuePredicate = iri(CONVERSION_NS + "value")
        for ((key, item) in entries) {
            val entry = blank()
            quad(node, CONVERSION_NS + "entry", entry)
            pending.add(Child(entry, keyPredicate, key))
            pending.add(Child(entry, valuePredicate, item))
        }
        return node
    }

    private fun term(value: Value, pending: MutableList<Child>): Int =
        when (value) {
            is TextValue -> literal(value.text)
            is BoolValue -> typed(TypedValue(1, value.value))
            is IntValue -> typed(TypedValue(3, value.value))
            is BytesValue -> typed(TypedValue(5, value.bytes))
            is FloatValue -> literal(value.bits.toString(16).uppercase().padStart(16, '0'), CONVERSION_NS + "Float64")
            is NullValue -> iri(CONVERSION_NS + "Null")
            is SimpleValue ->
                if (value.number == 23) iri(CONVERSION_NS + "Undefined") else literal(value.number.toString(), CONVERSION_NS + "Simple")
            is InvalidText -> throw InvalidCarriedText()
            is ListValue -> listTerm(value.items, pending)
            is MapValue -> mapTerm(value.entries, pending)
            is TaggedValue -> {
                val node = blank()
                quad(node, RDF_NS + "type", iri(CONVERSION_NS + "Tagged"))
                quad(node, CONVERSION_NS + "tag", typed(TypedValue(3, unsigned(value.number))))
                pending.add(Child(node, iri(CONVERSION_NS + "content"), value.value))
                node
            }
        }

    /** Returns the term of a carried source value and adds its P9 statements. */
    fun mapValue(value: Value): Int {
        val pending = ArrayList<Child>()
        val root = term(value, pending)
        while (pending.isNotEmpty()) {
            val child = pending.removeAt(pending.lastIndex)
            rows.add(QuadRow(child.subject, child.predicate, term(child.value, pending), dataset))
        }
        return root
    }

    /** Records one source segment and its own metadata in the conversion graph. */
    fun addSegment(ordinal: Int, header: MapValue, metadata: List<MapValue> = emptyList()): Int {
        val fields = LinkedHashMap<String, Value>()
        for ((key, value) in header.entries) if (key is TextValue && key.text in HEADER_FIELDS) fields[key.text] = value
        val profile = carriedText(fields["prof"] ?: TextValue("generic"), "profile")
        val layout = fields["layout"]?.let { carriedText(it, "layout") }
        val merged =
            mergeLegacyMaps(
                metadata.map { value ->
                    for ((key, _) in value.entries) carriedText(key, "segment metadata key")
                    value
                },
            )
        val catalog = fields["cat"]?.let(::catalogExtensions) ?: MapValue.EMPTY
        val segment = blank()
        quad(dataset, CONVERSION_NS + "segment", segment)
        quad(segment, RDF_NS + "type", iri(CONVERSION_NS + "Segment"))
        quad(segment, CONVERSION_NS + "ordinal", typed(TypedValue(3, BigInteger.valueOf(ordinal.toLong()))))
        quad(segment, CONVERSION_NS + "profile", literal(profile))
        if (layout != null) quad(segment, CONVERSION_NS + "layout", literal(layout))
        val meta = fields["meta"]
        if (meta != null) quad(segment, CONVERSION_NS + "headerMeta", mapValue(meta))
        for ((predicate, value) in listOf("headerExtension" to extensions(header, HEADER_FIELDS), "catalogExtension" to catalog)) {
            if (value.entries.isNotEmpty()) quad(segment, CONVERSION_NS + predicate, mapValue(value))
        }
        addSegmentMetadata(segment, merged)
        return segment
    }

    /** States the segment metadata after the source fold merges its keys. */
    fun addSegmentMetadata(segment: Int, metadata: MapValue) {
        if (metadata.entries.isNotEmpty()) quad(segment, CONVERSION_NS + "segmentMeta", mapValue(metadata))
    }

    /** Carries frame fields that have no image in the source rows or blob set. */
    fun addFrame(segment: Int, ordinal: Int, item: SourceItem, termNotes: List<TermNote> = emptyList()) {
        val frameType = checkNotNull(item.kind) { "a source frame has a type" }
        val carried = frameValues(frameType, item.envelope, item.payload)
        if (carried.isEmpty() && termNotes.isEmpty()) return
        val node = blank()
        quad(node, RDF_NS + "type", iri(CONVERSION_NS + "Frame"))
        quad(node, CONVERSION_NS + "inSegment", segment)
        quad(node, CONVERSION_NS + "frameOrdinal", typed(TypedValue(3, BigInteger.valueOf(ordinal.toLong()))))
        quad(node, CONVERSION_NS + "frameType", literal(frameType))
        for ((predicate, value) in carried) quad(node, CONVERSION_NS + predicate, mapValue(value))
        for (note in termNotes) {
            val termNode = blank()
            quad(node, CONVERSION_NS + "termNote", termNode)
            quad(termNode, RDF_NS + "type", iri(CONVERSION_NS + "TermNote"))
            quad(termNode, CONVERSION_NS + "termIndex", typed(TypedValue(3, BigInteger.valueOf(note.index.toLong()))))
            quad(termNode, CONVERSION_NS + "termValue", note.term)
            quad(termNode, CONVERSION_NS + "termKeys", mapValue(note.keys))
        }
    }

    /** States a blob declaration or an external blob in the conversion graph. */
    fun addBlob(digest: BlobDigest, mediaType: String?, representation: String?, extras: MapValue, external: Boolean): Int {
        val node = blank()
        val kind = if (external) "ExternalBlob" else "BlobDeclaration"
        quad(node, RDF_NS + "type", iri(CONVERSION_NS + kind))
        when (digest) {
            is DigestBytes -> quad(node, CONVERSION_NS + "digest", typed(TypedValue(5, digest.bytes)))
            is DigestText -> quad(node, CONVERSION_NS + "digestText", literal(digest.text))
        }
        if (mediaType != null) quad(node, CONVERSION_NS + "mediaType", literal(mediaType))
        if (representation != null) quad(node, CONVERSION_NS + "representation", literal(representation))
        if (extras.entries.isNotEmpty()) quad(node, CONVERSION_NS + "pub", mapValue(extras))
        return node
    }
}
