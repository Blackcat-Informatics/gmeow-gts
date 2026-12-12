// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import java.math.BigInteger

/** Project legacy suppression directives into the P9 records and vocabulary. */

private val DIRECTIVE_FIELDS = setOf("reason", "by", "targets")
private val TARGET_FIELDS = mapOf("term" to "id", "reifier" to "id", "quad" to "q", "blob" to "digest", "frame" to "id")

/** One of the P9 item rules (5, 9, 10, 14) triggered by a suppression directive. */
class SuppressionSourceError(val rule: Int) : RuntimeException("source suppression directive failed P9 item rule $rule")

/** What a suppression target names: a term, an exact quad, a digest, or a text that is not UTF-8. */
sealed interface TargetValue

data class TermTarget(val id: Int) : TargetValue

data class QuadTarget(val row: QuadRow) : TargetValue

data class DigestTarget(val digest: BlobDigest) : TargetValue

data class InvalidTarget(val text: InvalidText) : TargetValue

private class Target(val kind: String, val value: TargetValue, val extra: MapValue)

private class Directive(
    val segment: Int,
    val ordinal: Int,
    val reason: String?,
    val author: Int?,
    val extra: MapValue,
    val targets: List<Target>,
) {
    fun hasMetadata(): Boolean = reason != null || author != null || extra.entries.isNotEmpty() || targets.any { it.extra.entries.isNotEmpty() }
}

private fun rowGraph(row: Row): Int? =
    when (row) {
        is QuadRow -> row.graph
        is ReifierBindingRow -> row.graph
        is AnnotationRow -> row.graph
        is EmptyGraphRow -> row.graph
    }

/** Source hiding by value and by declaration occurrence under P9 section 5.8. */
class SourceVisibility(val hiddenRows: Set<Row>, val blobs: List<Pair<BlobImage, Boolean>>) {
    /** Returns whether the v2 hiding rule agrees with the source's hiding. */
    fun agrees(rows: Iterable<Row>, records: RecordFold, vocabulary: Int): Boolean {
        val hidden = records.hiddenLines.filterTo(HashSet()) { rowGraph(it) != vocabulary }
        if (hidden != hiddenRows) return false
        val nodes = HashMap<Int, Boolean>()
        for ((image, wasHidden) in blobs) {
            val reference = image.reference
            if (reference != null && (reference in records.hiddenBlobs) != wasHidden) return false
            val node = image.node
            if (node != null && nodes.getOrPut(node) { wasHidden } != wasHidden) return false
        }
        return rows.all { row ->
            row !is QuadRow || row.graph != vocabulary || row.subject !in nodes || (row in records.hiddenLines) == nodes.getValue(row.subject)
        }
    }
}

private fun fieldsOf(value: MapValue): Map<String, Value> {
    val result = LinkedHashMap<String, Value>()
    for ((key, field) in value.entries) if (key is TextValue) result[key.text] = field
    return result
}

private fun resolveTerm(rdf: ConversionSegment, raw: Value, errors: MutableSet<Int>, missing: Int): Int? {
    if (raw is IntValue) {
        try {
            return rdf.term(raw.value)
        } catch (error: RdfSourceError) {
            check(error.rule == 5) { "unexpected rule ${error.rule}" }
            errors.add(missing)
        }
    } else {
        errors.add(14)
    }
    return null
}

private fun target(raw: Value, rdf: ConversionSegment, errors: MutableSet<Int>): Pair<Target?, Boolean> {
    if (raw !is MapValue) {
        errors.add(14)
        return null to false
    }
    val fields = fieldsOf(raw)
    val kind = (fields["kind"] as? TextValue)?.text
    val member = TARGET_FIELDS[kind]
    if (kind == null || member == null) {
        errors.add(14)
        return null to false
    }
    val extra = extensions(raw, setOf("kind", member))
    if (containsInvalidText(extra)) errors.add(9)
    return targetValue(kind, fields[member], extra, rdf, errors) to extra.entries.isNotEmpty()
}

private fun quadTarget(items: List<Value>, extra: MapValue, rdf: ConversionSegment, errors: MutableSet<Int>): Target? {
    val resolved = items.take(4).map { resolveTerm(rdf, it, errors, 5) }
    try {
        rdf.rowPositions(RowKind.QUADS, resolved)
    } catch (error: RdfSourceError) {
        check(error.rule == 10) { "unexpected rule ${error.rule}" }
        errors.add(10)
    }
    if (items.size != 3 && items.size != 4) errors.add(14)
    val terms = resolved.filterNotNull()
    if (terms.size == items.size && (terms.size == 3 || terms.size == 4)) {
        return Target("quad", QuadTarget(QuadRow(terms[0], terms[1], terms[2], terms.getOrNull(3))), extra)
    }
    return null
}

private fun targetValue(kind: String, value: Value?, extra: MapValue, rdf: ConversionSegment, errors: MutableSet<Int>): Target? {
    if (kind == "term" || kind == "reifier") {
        val ref = resolveTerm(rdf, value ?: NullValue, errors, 5) ?: return null
        return Target(kind, TermTarget(ref), extra)
    }
    if (kind == "quad") {
        if (value !is ListValue) {
            errors.add(14)
            return null
        }
        return quadTarget(value.items, extra, rdf, errors)
    }
    val digest: TargetValue? =
        when {
            value is InvalidText -> InvalidTarget(value)
            value is TextValue -> DigestTarget(DigestText(value.text))
            value is BytesValue && value.bytes.size == 32 -> DigestTarget(DigestBytes(value.bytes))
            else -> null
        }
    if (digest == null) {
        errors.add(14)
        return null
    }
    return Target(kind, digest, extra)
}

private fun blobTargets(image: BlobImage): List<ResolvedSuppression> {
    val targets = ArrayList<ResolvedSuppression>()
    if (image.node != null) targets.add(ResolvedSuppression(SuppressionKind.TERM, listOf(TermRef(image.node))))
    if (image.reference != null) targets.add(ResolvedSuppression(SuppressionKind.BLOB, referent = image.reference))
    return targets
}

private fun lineTargets(row: Row): Pair<List<ResolvedLeaf>, List<ResolvedSuppression>> {
    val graph: List<ResolvedLeaf> = rowGraph(row)?.let { listOf(TermRef(it)) } ?: emptyList()
    val options = ArrayList<ResolvedSuppression>()
    if (graph.isNotEmpty()) options.add(ResolvedSuppression(SuppressionKind.GRAPH, graph))
    val exact = exactLineTarget(row) ?: return graph to options
    if (row is AnnotationRow) options.add(ResolvedSuppression(SuppressionKind.REIFIER, listOf(TermRef(row.reifier))))
    if (row is ReifierBindingRow) options.add(ResolvedSuppression(SuppressionKind.REIFIER, listOf(TermRef(row.reifier))))
    options.add(exact)
    return (exact.terms + graph) to options
}

/** Finds targeted terms in a term DAG, visiting each reachable node once. */
private class TermOccurrences(private val pool: TermPool, private val targets: Set<Int>) {
    private val cache = HashMap<Int, Boolean>()

    fun contains(leaf: ResolvedLeaf): Boolean {
        if (targets.isEmpty()) return false
        val root = (leaf as TermRef).id
        val pending = arrayListOf(root)
        while (pending.isNotEmpty()) {
            val current = pending.last()
            if (current in cache) {
                pending.removeAt(pending.lastIndex)
                continue
            }
            val term = pool.term(current)
            var direct = current in targets
            if (term is Triple) {
                val components = listOf(term.subject, term.predicate, term.obj)
                val unseen = components.filter { it !in cache }
                if (unseen.isNotEmpty()) {
                    pending.addAll(unseen)
                    continue
                }
                direct = direct || components.any { cache.getValue(it) }
            }
            cache[current] = direct
            pending.removeAt(pending.lastIndex)
        }
        return cache.getValue(root)
    }
}

/** Returns the lines, bindings and blobs that the suppression entries hide. */
private fun hiddenRecords(
    entries: Set<ResolvedSuppression>,
    lines: Iterable<Row>,
    bindings: Set<ResolvedBinding>,
    present: Set<BlobReference>,
    pool: TermPool,
): HiddenRecords {
    if (entries.isEmpty()) return HiddenRecords(emptySet(), emptySet(), emptySet())
    val targets = HashSet<Int>()
    for (entry in entries) {
        val first = entry.terms.firstOrNull()
        if (entry.kind == SuppressionKind.TERM && first is TermRef) targets.add(first.id)
    }
    val occurrences = TermOccurrences(pool, targets)
    val hiddenLines = LinkedHashSet<Row>()
    val hiddenBindings = LinkedHashSet<ResolvedBinding>()
    val hiddenBlobs = LinkedHashSet<BlobReference>()
    for (line in lines) {
        val (slots, options) = lineTargets(line)
        // Check every slot so hidden lines can still witness more than one rule.
        val occurs = slots.count { occurrences.contains(it) } > 0
        if (occurs || options.any { it in entries }) hiddenLines.add(line)
    }
    for (binding in bindings) {
        if (binding.term is TermRef) {
            val exact = ResolvedSuppression(SuppressionKind.BINDING, listOf(binding.term), referent = binding.referent)
            if (exact in entries) hiddenBindings.add(binding)
        }
        if (occurrences.contains(binding.term)) hiddenBindings.add(binding)
    }
    for (entry in entries) {
        val referent = entry.referent
        if (entry.kind == SuppressionKind.BLOB && referent is BlobReference && referent in present) hiddenBlobs.add(referent)
    }
    return HiddenRecords(hiddenLines, hiddenBindings, hiddenBlobs)
}

/** Collects targets while reading and resolves digest targets over the full source. */
class ConversionSuppression(private val blobs: ConversionBlobs) {
    private val directives = ArrayList<Directive>()
    private val frames = HashMap<ByteString, MutableList<Pair<RecordLocation, List<Row>>>>()

    /** Remembers the typed contribution of a source frame with a verified ID. */
    fun addFrame(identifier: ByteArray, location: RecordLocation, rows: List<Row> = emptyList()) {
        blobs.holdDigest(BytesValue(identifier))
        frames.getOrPut(ByteString(identifier)) { ArrayList() }.add(location to rows)
    }

    /** Registers digest positions in a decoded directive. */
    fun holdDigests(payload: Value) {
        if (payload !is MapValue) return
        val targets = fieldsOf(payload)["targets"] as? ListValue ?: return
        for (target in targets.items) {
            if (target !is MapValue) continue
            val fields = fieldsOf(target)
            val kind = (fields["kind"] as? TextValue)?.text
            if (kind == "frame") blobs.holdDigest(fields["id"]) else if (kind == "blob") blobs.holdDigest(fields["digest"])
        }
    }

    /**
     * Judges every member of the item and resolves its local term IDs. Throws
     * [SuppressionSourceError] with the lowest rule that the item fails.
     */
    fun addDirective(segment: Int, ordinal: Int, rdf: ConversionSegment, payload: Value, envelope: MapValue = MapValue.EMPTY) {
        holdDigests(payload)
        val errors = HashSet<Int>()
        if (frameValues("suppress", envelope, payload).any { (_, value) -> containsInvalidText(value) }) errors.add(9)
        if (payload !is MapValue) throw SuppressionSourceError(if (errors.isNotEmpty()) 9 else 14)
        val fields = fieldsOf(payload)
        val extra = extensions(payload, DIRECTIVE_FIELDS)
        val reason = fields["reason"]
        if (containsInvalidText(extra) || reason is InvalidText) errors.add(9)
        if ("reason" in fields && reason !is TextValue && reason !is InvalidText) errors.add(14)
        val author = fields["by"]?.let { resolveTerm(rdf, it, errors, 14) }
        val rawTargets = fields["targets"]
        val targets = ArrayList<Target>()
        var hasMetadata = "by" in fields || "reason" in fields || extra.entries.isNotEmpty()
        if (rawTargets is ListValue) {
            for (raw in rawTargets.items) {
                val (resolved, hasExtension) = target(raw, rdf, errors)
                hasMetadata = hasMetadata || hasExtension
                if (resolved != null) targets.add(resolved)
            }
        } else {
            errors.add(14)
        }
        val directive = Directive(segment, ordinal, (reason as? TextValue)?.text, author, extra, targets)
        if (hasMetadata && targets.any { it.value is InvalidTarget }) errors.add(9)
        if (errors.isNotEmpty()) throw SuppressionSourceError(errors.min())
        directives.add(directive)
    }

    private fun entries(target: Target, converted: ConvertedBlobs): List<ResolvedSuppression> {
        val result = ArrayList<ResolvedSuppression>()
        when (val value = target.value) {
            is TermTarget -> {
                val kind = if (target.kind == "term") SuppressionKind.TERM else SuppressionKind.REIFIER
                result.add(ResolvedSuppression(kind, listOf(TermRef(value.id))))
            }
            is QuadTarget -> result.add(checkNotNull(exactLineTarget(value.row)))
            is InvalidTarget -> Unit
            is DigestTarget -> {
                val digest = blobs.resolveDigest(value.digest)
                if (target.kind == "blob") {
                    converted.images[digest]?.let { result.addAll(blobTargets(it)) }
                } else if (digest is DigestBytes) {
                    for ((location, rows) in frames[ByteString(digest.bytes)] ?: emptyList()) {
                        for (row in rows) exactLineTarget(row)?.let { result.add(it) }
                        for (occurrence in converted.frames[location] ?: emptyList()) result.addAll(blobTargets(occurrence.image))
                    }
                }
            }
        }
        return result
    }

    private fun describe(directive: Directive, graph: ConversionGraph) {
        val node = graph.blank()
        graph.quad(node, RDF_NS + "type", graph.iri(CONVERSION_NS + "SuppressDirective"))
        graph.quad(node, CONVERSION_NS + "inSegment", directive.segment)
        graph.quad(node, CONVERSION_NS + "frameOrdinal", graph.typed(TypedValue(3, BigInteger.valueOf(directive.ordinal.toLong()))))
        if (directive.reason != null) graph.quad(node, CONVERSION_NS + "reason", graph.literal(directive.reason))
        if (directive.author != null) graph.quad(node, CONVERSION_NS + "by", directive.author)
        if (directive.extra.entries.isNotEmpty()) graph.quad(node, CONVERSION_NS + "extension", graph.mapValue(directive.extra))
        for ((ordinal, target) in directive.targets.withIndex()) {
            val other = graph.blank()
            graph.quad(node, CONVERSION_NS + "target", other)
            graph.quad(other, RDF_NS + "type", graph.iri(CONVERSION_NS + "SuppressTarget"))
            graph.quad(other, CONVERSION_NS + "targetOrdinal", graph.typed(TypedValue(3, BigInteger.valueOf(ordinal.toLong()))))
            graph.quad(other, CONVERSION_NS + "targetKind", graph.literal(target.kind))
            describeTarget(other, target, graph)
        }
    }

    private fun describeTarget(node: Int, target: Target, graph: ConversionGraph) {
        when (val value = target.value) {
            is TermTarget -> graph.quad(node, CONVERSION_NS + "targetTerm", value.id)
            is QuadTarget -> {
                val row = value.row
                val triple = graph.pool.intern(Triple(row.subject, row.predicate, row.obj))
                graph.quad(node, CONVERSION_NS + "targetTerm", triple)
                if (row.graph != null) graph.quad(node, CONVERSION_NS + "targetGraph", row.graph)
            }
            is InvalidTarget -> throw RdfSourceError(9, "a described suppression target requires valid text")
            is DigestTarget ->
                when (val digest = blobs.resolveDigest(value.digest)) {
                    is DigestBytes -> graph.quad(node, CONVERSION_NS + "targetDigest", graph.typed(TypedValue(5, digest.bytes)))
                    is DigestText -> graph.quad(node, CONVERSION_NS + "digestText", graph.literal(digest.text))
                }
        }
        if (target.extra.entries.isNotEmpty()) graph.quad(node, CONVERSION_NS + "extension", graph.mapValue(target.extra))
    }

    /** States the directives and applies the shared v2 hiding rule. */
    fun project(graph: ConversionGraph, lines: Iterable<Row>, converted: ConvertedBlobs): RecordFold {
        val entries = LinkedHashSet<ResolvedSuppression>()
        for (directive in directives) {
            if (directive.hasMetadata()) describe(directive, graph)
            for (target in directive.targets) entries.addAll(entries(target, converted))
        }
        val present = converted.declarations.mapTo(HashSet()) { BlobReference(it.name.algorithm, it.name.digest) }
        val hidden = hiddenRecords(entries, lines.asSequence().plus(graph.rows).asIterable(), LinkedHashSet(converted.bindings), present, graph.pool)
        return RecordFold(converted.bindings, entries, emptyList(), emptyList(), hidden)
    }

    /** Applies the legacy visibility conventions independently of the v2 entries. */
    fun sourceVisibility(graph: ConversionGraph, lines: Iterable<Row>, converted: ConvertedBlobs): SourceVisibility {
        val terms = HashSet<Int>()
        val reifiers = HashSet<Int>()
        val exact = HashSet<Pair<Any, List<ULong>>>()
        val located = HashSet<RecordLocation>()
        val digests = HashSet<BlobDigest>()
        for (directive in directives) {
            for (target in directive.targets) {
                when (val value = target.value) {
                    is TermTarget -> (if (target.kind == "term") terms else reifiers).add(value.id)
                    is QuadTarget -> exact.add(QuadRow::class to rowKey(value.row))
                    is InvalidTarget -> Unit
                    is DigestTarget -> {
                        val digest = blobs.resolveDigest(value.digest)
                        if (target.kind == "blob") {
                            digests.add(digest)
                        } else if (digest is DigestBytes) {
                            for ((location, rows) in frames[ByteString(digest.bytes)] ?: emptyList()) {
                                located.add(location)
                                for (row in rows) exact.add(row::class to rowKey(row))
                            }
                        }
                    }
                }
            }
        }

        val occurrences = TermOccurrences(graph.pool, terms)
        val hiddenRows = LinkedHashSet<Row>()
        for (line in lines) {
            val shape = checkNotNull(slots(line))
            val byReifier = (line is AnnotationRow && line.reifier in reifiers) || (line is ReifierBindingRow && line.reifier in reifiers)
            if ((line::class to rowKey(line)) in exact || byReifier || shape.orderedTerms().any { occurrences.contains(TermRef(it)) }) {
                hiddenRows.add(line)
            }
        }
        val images = ArrayList<Pair<BlobImage, Boolean>>()
        for ((location, occurrencesAt) in converted.frames) {
            for (item in occurrencesAt) {
                // Declarations of one digest share the projected metadata and blob-set entry,
                // including an external frame's metadata.
                images.add(converted.images.getValue(item.digest) to (location in located || item.digest in digests))
            }
        }
        return SourceVisibility(hiddenRows, images)
    }
}
