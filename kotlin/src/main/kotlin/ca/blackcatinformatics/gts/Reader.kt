// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

private const val STREAM_DIGEST = "https://w3id.org/gts/stream#digest"

data class FileSegments(
    val segments: List<Graph>,
    val torn: Int,
    val fatal: Diagnostic? = null,
)

private data class PayloadError(
    val unavailable: Boolean,
    val reason: String,
    val detail: CborText,
    val damaged: Boolean,
) {
    constructor(unavailable: Boolean, reason: String, detail: String, damaged: Boolean) : this(unavailable, reason, CborText(detail), damaged)
}

private data class IndexRecord(
    val pos: Int,
    val count: Int,
    val head: ByteString,
)

private data class BlobEvent(
    val pos: Int,
    val digest: String,
    val described: Boolean,
)

private class Folder(
    private val graph: Graph,
    private val catalog: Map<Long, CborText>,
) {
    val indexRecords: MutableList<IndexRecord> = mutableListOf()
    val described: MutableSet<CborText> = mutableSetOf()
    val blobEvents: MutableList<BlobEvent> = mutableListOf()

    fun diag(code: String, detail: String, index: Int? = null) {
        graph.diagnostics += Diagnostic(code, detail, index)
    }

    fun foldFrame(frame: CborMap, index: Int) {
        val frameType = frame.getTextKey("t") as? CborText ?: CborText("")
        val kind = frameType.knownText("terms", "quads", "reifies", "annot", "blob", "meta", "suppress", "snapshot", "index", "opaque")
        val payload = payload(frame, kind == "blob")
        if (payload.error != null) {
            val perr = payload.error
            if (perr.unavailable) {
                opaque(frame, frameType, perr.reason)
                graph.diagnostics += Diagnostic(diagCodeFor(perr.reason), perr.detail, index)
            } else {
                opaque(frame, frameType, "damaged")
                graph.diagnostics += Diagnostic("DamagedFrame", perr.detail.surroundedBy("payload decode failed: "), index)
            }
            return
        }
        try {
            when (kind) {
                "terms" -> hTerms(payload.value, index)
                "quads" -> hQuads(payload.value, index)
                "reifies" -> hReifies(payload.value, index)
                "annot" -> hAnnot(payload.value, index)
                "blob" -> hBlob(payload.value as? CborBytes, frame, index)
                "meta" -> hMeta(payload.value)
                "suppress" -> hSuppress(payload.value)
                "snapshot" -> hSnapshot(payload.value, index)
                "index" -> hIndex(payload.value, index)
                "opaque" -> hOpaque(payload.value)
                else -> {
                    opaque(frame, frameType, "unknown-frame-type")
                    graph.diagnostics += Diagnostic("UnknownFrameType", frameType.surroundedBy("unsupported frame type '", "'"), index)
                }
            }
        } catch (err: RuntimeException) {
            opaque(frame, frameType, "damaged")
            diag("DamagedFrame", "fold failed: ${err.message ?: err.toString()}", index)
        }
    }

    private data class PayloadResult(val value: CborValue?, val error: PayloadError? = null)

    private fun payload(frame: CborMap, isBlob: Boolean): PayloadResult {
        val d = frame.getTextKey("d")
        val x = frame.getTextKey("x")
        if (x is CborArray && x.value.isNotEmpty()) {
            val bytes = (d as? CborBytes)?.value?.view
                ?: return PayloadResult(
                    null,
                    PayloadError(false, "", "transformed frame 'd' must be a byte string", true),
                )
            val chain = resolveCodecs(x.value)
            if (chain.error != null) return PayloadResult(null, chain.error)
            val decoded =
                try {
                    decodeNamedChain(chain.codecs, bytes)
                } catch (err: CodecException) {
                    return PayloadResult(null, PayloadError(!err.failed, err.reason, err.detailText, err.failed))
                } catch (err: Exception) {
                    return PayloadResult(null, PayloadError(false, "", err.message.orEmpty(), true))
                }
            if (isBlob) return PayloadResult(CborBytes(ByteString(decoded)))
            return try {
                PayloadResult(decode(decoded))
            } catch (err: RuntimeException) {
                PayloadResult(null, PayloadError(false, "", "payload decode failed: ${err.message}", true))
            }
        }
        return PayloadResult(d)
    }

    private data class CodecResolution(val codecs: List<CborText>, val error: PayloadError? = null)

    private fun resolveCodecs(ids: List<CborValue>): CodecResolution {
        val out = mutableListOf<CborText>()
        for (id in ids) {
            val n = id.asInt()?.toLong()
                ?: return CodecResolution(
                    emptyList(),
                    PayloadError(true, "unknown-codec", "codec id $id not an integer", false),
                )
            val codec = catalog[n]
                ?: return CodecResolution(
                    emptyList(),
                    PayloadError(true, "unknown-codec", "codec id $n not in catalog", false),
                )
            out += codec
        }
        return CodecResolution(out)
    }

    private fun hTerms(payload: CborValue?, index: Int) {
        val rows = (payload as? CborArray)?.value ?: return
        for (raw in rows) {
            val entries = raw as? CborMap ?: continue
            val kind = termKindFromWire(entries.getTextKey("k").asInt() ?: 0)
            val value = entries.getTextKey("v") as? CborText ?: CborText("")
            val lang = entries.getTextKey("l") as? CborText
            val direction = entries.getTextKey("dir").knownText("ltr", "rtl")
            val termId = graph.storedTerms.size
            fun sanitize(v: CborValue?): Int? {
                val n = v.asInt() ?: return null
                return if (n in 0 until termId) n else null
            }
            fun outOfRange(v: CborValue?): Boolean {
                val n = v.asInt() ?: return false
                return n !in 0 until termId
            }
            val datatype = sanitize(entries.getTextKey("dt"))
            val reifier = sanitize(entries.getTextKey("rf"))
            // §7.3/§7.5: "tt" carries the triple term's OWN components and, like "dt"/"rf", every
            // component MUST name an already-introduced term. A forward/out-of-range component
            // drops the whole "tt" (the term degrades to its "rf" fallback, else stays unbound).
            val rawTriple = tripleFromWire(entries.getTextKey("tt"))
            var triple = rawTriple?.takeIf { it.s in 0 until termId && it.p in 0 until termId && it.o in 0 until termId }
            if (outOfRange(entries.getTextKey("dt")) ||
                outOfRange(entries.getTextKey("rf")) ||
                (rawTriple != null && triple == null)
            ) {
                diag("ForwardReference", "term $termId has an out-of-range ref", index)
            }
            if (triple != null && !checkTripleTermPositions(triple, termId, index)) triple = null
            graph.storedTerms += StoredTerm(kind, value, datatype, lang, reifier, direction, triple)
        }
    }

    private fun hQuads(payload: CborValue?, index: Int) {
        val rows = (payload as? CborArray)?.value ?: return
        for (row in rows) {
            val items = (row as? CborArray)?.value ?: continue
            if (items.size < 3) continue
            val s = items[0].asInt()
            val p = items[1].asInt()
            val o = items[2].asInt()
            val hasGraph = items.size >= 4
            val g = if (hasGraph) items[3].asInt() else null
            if (s == null || p == null || o == null || (hasGraph && g == null)) {
                diag("DamagedFrame", "quad has non-integer term ids", index)
                continue
            }
            if (!checkPositions(s, p, o, g, index)) continue
            graph.quads += Quad(s, p, o, g)
            if (graph.storedTerms[p].spelling.matches(STREAM_DIGEST)) {
                val obj = graph.storedTerms[o]
                if (obj.spelling.length > 0) described += obj.spelling
            }
        }
    }

    private fun hReifies(payload: CborValue?, index: Int) {
        val rows =
            (payload as? CborArray)?.value
                ?: run {
                    diag("DamagedFrame", "reifies payload must be a row array", index)
                    return
                }
        for (row in rows) {
            val items = (row as? CborArray)?.value ?: continue
            if (items.size != 4 && items.size != 5) continue
            val rid = items[0].asInt()
            val s = items[1].asInt()
            val p = items[2].asInt()
            val o = items[3].asInt()
            val hasGraph = items.size == 5
            val g = if (hasGraph) items[4].asInt() else null
            val n = graph.storedTerms.size
            if (
                rid == null ||
                s == null ||
                p == null ||
                o == null ||
                (hasGraph && g == null) ||
                rid !in 0 until n ||
                s !in 0 until n ||
                p !in 0 until n ||
                o !in 0 until n ||
                (g != null && g !in 0 until n)
            ) {
                diag("DamagedFrame", "reifies row has bad/out-of-range ids", index)
                continue
            }
            if (!checkReifierIsNode(rid, index)) continue
            if (!checkReifierPositions(s, p, o, g, index)) continue
            // §7.3: rdf:reifies is NOT functional. Several triples may be bound to one reifier id
            // and each row keeps its own graph slot; only byte-identical rows collapse (§7.8). No
            // row is ever dropped or reordered here.
            graph.setReifier(rid, Triple(s, p, o), g)
        }
    }

    private fun hAnnot(payload: CborValue?, index: Int) {
        val rows = (payload as? CborArray)?.value ?: return
        for (row in rows) {
            val items = (row as? CborArray)?.value ?: continue
            if (items.size != 3 && items.size != 4) continue
            val r = items[0].asInt()
            val p = items[1].asInt()
            val v = items[2].asInt()
            val hasGraph = items.size == 4
            val g = if (hasGraph) items[3].asInt() else null
            val n = graph.storedTerms.size
            if (
                r == null ||
                p == null ||
                v == null ||
                (hasGraph && g == null) ||
                r !in 0 until n ||
                p !in 0 until n ||
                v !in 0 until n ||
                (g != null && g !in 0 until n)
            ) {
                diag("DamagedFrame", "annot row has bad/out-of-range ids", index)
                continue
            }
            if (graph.storedTerms[p].kind != TermKind.IRI) {
                diag("PositionConstraint", "annot predicate $p not an IRI", index)
                continue
            }
            if (g != null) {
                val graphKind = graph.storedTerms[g].kind
                if (graphKind == TermKind.LITERAL || graphKind == TermKind.TRIPLE) {
                    diag("PositionConstraint", "annot graph name is not an IRI or blank node", index)
                    continue
                }
            }
            graph.annotations += AnnotationEntry(r, p, v, g)
        }
    }

    private fun hBlob(payload: CborBytes?, frame: CborMap, index: Int) {
        val data = payload?.value ?: return
        val digest = digestStr(data.view)
        (frame.getTextKey("pub") as? CborMap)?.let { graph.setBlobMeta(digest, it) }
        graph.setBlob(digest, data)
        blobEvents += BlobEvent(index, digest, CborText(digest) in described)
    }

    private fun hMeta(payload: CborValue?) {
        val entries = (payload as? CborMap)?.value ?: return
        for ((key, value) in entries) {
            val spelling = key as? CborText ?: CborText(buildList { appendCborSpelling(key) })
            graph.setMeta(spelling, value)
        }
    }

    private fun hSuppress(payload: CborValue?) {
        val entries = payload as? CborMap ?: return
        val targets = (entries.getTextKey("targets") as? CborArray)?.value?.filterIsInstance<CborMap>() ?: return
        val by = entries.getTextKey("by").asInt()
        graph.storedSuppressions += StoredSuppression(targets, entries.getTextKey("reason") as? CborText ?: CborText(""), by)
    }

    private fun hSnapshot(payload: CborValue?, index: Int) {
        val entries = payload as? CborMap ?: return
        val base = graph.storedTerms.size
        fun shift(v: CborValue): CborValue = v.asInt()?.let { uint(it + base) } ?: v
        fun shiftRow(row: CborValue): CborValue {
            val items = (row as? CborArray)?.value ?: return row
            return CborArray(items.map { shift(it) })
        }
        (entries.getTextKey("terms") as? CborArray)?.let { terms ->
            hTerms(
                CborArray(
                    terms.value.map { raw ->
                        val m = raw as? CborMap ?: return@map raw
                        CborMap(
                            m.value.map { (k, v) ->
                                // A snapshot's local ids are shifted into the enclosing segment's
                                // id space; each "tt" component shifts too (§7.3).
                                k to
                                    when (k.knownText("dt", "rf", "tt")) {
                                        "dt", "rf" -> shift(v)
                                        "tt" -> shiftRow(v)
                                        else -> v
                                    }
                            },
                        )
                    },
                ),
                index,
            )
        }
        (entries.getTextKey("quads") as? CborArray)?.let { hQuads(CborArray(it.value.map(::shiftRow)), index) }
        val reifies = entries.getTextKey("reifies")
        if (reifies is CborMap) {
            diag("DamagedFrame", "snapshot reifies payload must be a row array", index)
        }
        if (reifies is CborArray) {
            hReifies(CborArray(reifies.value.map(::shiftRow)), index)
        }
        (entries.getTextKey("annot") as? CborArray)?.let { hAnnot(CborArray(it.value.map(::shiftRow)), index) }
        (entries.getTextKey("blobs") as? CborMap)?.value?.forEach { (_, v) ->
            (v as? CborBytes)?.value?.let { graph.setBlob(digestStr(it.view), it) }
        }
        hMeta(entries.getTextKey("meta"))
    }

    private fun hIndex(payload: CborValue?, index: Int) {
        val entries = payload as? CborMap ?: return
        val count = entries.getTextKey("count").asInt()
        val head = entries.byteField("head")
        if (count != null && head != null) indexRecords += IndexRecord(index, count, head)
    }

    private fun hOpaque(payload: CborValue?) {
        val entries = payload as? CborMap ?: return
        graph.storedOpaque +=
            StoredOpaque(
                id = (entries.getTextKey("id") as? CborBytes)?.value ?: ByteString(ByteArray(0)),
                frameType = entries.getTextKey("type") as? CborText ?: CborText("opaque"),
                reason = entries.getTextKey("reason") as? CborText ?: CborText("unknown-codec"),
                sigStat = entries.getTextKey("sigstat") as? CborText ?: CborText("none"),
                pubMeta = entries.getTextKey("pub"),
            )
    }

    private fun checkPositions(s: Int, p: Int, o: Int, g: Int?, index: Int): Boolean {
        val n = graph.storedTerms.size
        val inBounds = s in 0 until n && p in 0 until n && o in 0 until n && (g == null || g in 0 until n)
        if (!inBounds) {
            diag("PositionConstraint", "quad ($s,$p,$o,${g ?: "None"}) has out-of-range term ids", index)
            return false
        }
        var ok = graph.storedTerms[p].kind == TermKind.IRI
        if (graph.storedTerms[s].kind == TermKind.LITERAL) ok = false
        if (g != null) {
            val kind = graph.storedTerms[g].kind
            if (kind == TermKind.LITERAL || kind == TermKind.TRIPLE) ok = false
        }
        if (!ok) diag("PositionConstraint", "quad ($s,$p,$o,${g ?: "None"}) violates positions", index)
        return ok
    }

    /**
     * Enforce §7.4 positions on a self-describing triple term's `"tt"`.
     *
     * A triple term states a triple, so its components obey the same subject/predicate constraints
     * as any other triple: the predicate MUST be an IRI, the subject MUST NOT be a literal, and the
     * object may be anything. A violating `"tt"` is diagnosed and dropped.
     */
    private fun checkTripleTermPositions(triple: Triple, termId: Int, index: Int): Boolean {
        val ok = graph.storedTerms[triple.p].kind == TermKind.IRI && graph.storedTerms[triple.s].kind != TermKind.LITERAL
        if (!ok) {
            diag(
                "PositionConstraint",
                "triple term $termId 'tt' (${triple.s},${triple.p},${triple.o}) violates positions",
                index,
            )
        }
        return ok
    }

    /**
     * §7.3: every reifies row asserts `R rdf:reifies <<( S P O )>>`, so R lands in SUBJECT
     * position, where RDF 1.2 admits only an IRI or blank node — the same reason the graph
     * slot excludes those kinds. Kept separate from [checkReifierPositions] so that one stays
     * inside detekt's parameter budget.
     */
    private fun checkReifierIsNode(rid: Int, index: Int): Boolean {
        if (rid !in 0 until graph.storedTerms.size) return true
        val ridKind = graph.storedTerms[rid].kind
        if (ridKind != TermKind.LITERAL && ridKind != TermKind.TRIPLE) return true
        val noun = if (ridKind == TermKind.LITERAL) "literal" else "quoted triple"
        diag("PositionConstraint", "reifier row reifier $rid must be an IRI or blank node, not a $noun term", index)
        return false
    }

    private fun checkReifierPositions(s: Int, p: Int, o: Int, g: Int?, index: Int): Boolean {
        val n = graph.storedTerms.size
        val inBounds = s in 0 until n && p in 0 until n && o in 0 until n && (g == null || g in 0 until n)
        if (!inBounds) {
            diag("PositionConstraint", "reifier row has out-of-range term ids", index)
            return false
        }
        var ok = graph.storedTerms[p].kind == TermKind.IRI
        if (graph.storedTerms[s].kind == TermKind.LITERAL) ok = false
        if (g != null) {
            val kind = graph.storedTerms[g].kind
            if (kind == TermKind.LITERAL || kind == TermKind.TRIPLE) ok = false
        }
        if (!ok) diag("PositionConstraint", "reifier row violates term positions", index)
        return ok
    }

    fun opaque(frame: CborMap, frameType: CborText, reason: String) {
        val recipients = (frame.getTextKey("to") as? CborArray)?.value?.filterIsInstance<CborMap>().orEmpty()
        graph.storedOpaque +=
            StoredOpaque(
                id = frame.byteField("id") ?: ByteString(byteArrayOf()),
                frameType = frameType,
                reason = CborText(reason),
                sigStat = CborText(if (frame.getTextKey("sig") != null) "unverified" else "none"),
                pubMeta = frame.getTextKey("pub"),
                recipients = recipients,
            )
    }
}

/** Parse a wire `"tt"` value into a [Triple]; anything that is not three integers is absent. */
private fun tripleFromWire(value: CborValue?): Triple? {
    val items = (value as? CborArray)?.value ?: return null
    if (items.size != 3) return null
    val s = items[0].asInt() ?: return null
    val p = items[1].asInt() ?: return null
    val o = items[2].asInt() ?: return null
    return Triple(s, p, o)
}

/**
 * Diagnose the one incoherent shape that survives §7.3, in place.
 *
 * `rdf:reifies` is not functional, so a reifier id bound to several triples is ordinary RDF 1.2 and
 * is NOT a conflict. The single remaining incoherence is a `"tt"`-less (legacy indirect)
 * quoted-triple TERM whose reifier id binds MORE THAN ONE distinct triple: the file is asking for
 * one term with two meanings. `ConflictingReifier` is reported once per offending term; NO reifier
 * row is dropped, and the term keeps resolving to the first binding in file order.
 *
 * Runs on a fold that is about to be handed to a consumer (a whole read, or one segment of a
 * per-segment read), never twice over the same terms.
 */
fun checkConflictingReifiers(graph: Graph) {
    for ((termId, term) in graph.storedTerms.withIndex()) {
        if (term.kind != TermKind.TRIPLE || term.triple != null) continue
        val rid = term.reifier ?: continue
        val bindings = graph.reifierTriples(rid)
        if (bindings.size > 1) {
            graph.diagnostics +=
                Diagnostic(
                    "ConflictingReifier",
                    "legacy triple term $termId resolves through reifier $rid, which binds " +
                        "${bindings.size} distinct triples; state the triple with 'tt' (§7.3)",
                )
        }
    }
}

fun read(data: ByteArray, allowSegments: Boolean = true, expectedHead: ByteArray? = null): Graph =
    readGraph(WireBytes.of(data), allowSegments, expectedHead, copyBytes = true)

/** The source owns its byte chunks for the lifetime of the fold. */
internal fun read(data: WireBytes): Graph = readGraph(data, allowSegments = true, expectedHead = null, copyBytes = false)

private fun readGraph(data: WireBytes, allowSegments: Boolean, expectedHead: ByteArray?, copyBytes: Boolean): Graph {
    val scan = scanSegments(data, allowSegments, copyBytes)
    scan.fatal?.let { fatal -> return Graph().also { it.diagnostics += fatal } }
    val folded = scan.segments
    if (scan.nextSegment != null) {
        val boundary = scan.nextSegment
        return folded.single().also {
            checkConflictingReifiers(it)
            it.diagnostics += Diagnostic(
                "SegmentBoundary",
                "segment boundary at item $boundary but reader is in pre-segment mode; remainder of file NOT folded",
                boundary,
            )
        }
    }
    val out = if (folded.size == 1) folded.single() else unionSegments(folded)
    // §7.3: a reifier binding many triples is legal, so the surviving conflict shape is only
    // decidable once the whole fold (union included) is complete — a legacy triple term may
    // precede, or live in another segment from, the `reifies` rows that over-bind its reifier.
    checkConflictingReifiers(out)
    if (expectedHead != null) {
        val lastHead = out.storedHeads.lastOrNull() ?: ByteString(byteArrayOf())
        if (lastHead != ByteString(expectedHead)) {
            out.diagnostics += Diagnostic("TruncatedLog", "observed head does not match expected head")
        }
    }
    if (scan.torn >= 0) out.diagnostics += Diagnostic("TornAppendError", "torn at offset ${scan.torn}")
    return out
}

fun readFileSegments(data: ByteArray): FileSegments {
    val scan = scanSegments(WireBytes.of(data), allowSegments = true, copyBytes = true)
    val folded = scan.segments
    // Per-segment view (§14.1): each segment is handed to the consumer on its own, so the §7.3
    // conflict check runs once per segment rather than once on a union.
    folded.forEach(::checkConflictingReifiers)
    return FileSegments(folded, scan.torn.toInt(), scan.fatal)
}

private class SegmentScan(
    val segments: List<Graph>,
    val torn: Long,
    val fatal: Diagnostic?,
    val nextSegment: Int?,
)

private fun scanSegments(data: WireBytes, allowSegments: Boolean, copyBytes: Boolean): SegmentScan {
    val folded = mutableListOf<Graph>()
    var segment: SegmentFold? = null
    var fatal: Diagnostic? = null
    var nextSegment: Int? = null
    var index = 0
    val torn = visitItems(data, copyBytes) { _, item ->
        if (fatal != null) return@visitItems true
        if (isHeaderItem(item)) {
            segment?.let { folded += it.finish() }
            if (folded.isNotEmpty() && !allowSegments) {
                segment = null
                nextSegment = index
                return@visitItems false
            }
            segment = SegmentFold(item, index)
        } else if (segment == null) {
            fatal = Diagnostic("DamagedFrame", "first item is not a header", 0)
        } else {
            segment?.append(item, index)
        }
        index++
        true
    }
    segment?.let { folded += it.finish() }
    if (index == 0) fatal = Diagnostic("EmptyFile", "no CBOR items", 0)
    return SegmentScan(folded, torn, fatal, nextSegment)
}

/** Each bounded API field can expose a mutable array. Keep their projections independent while borrowing the wire bytes. */
private fun CborMap.byteField(name: String): ByteString? = (getTextKey(name) as? CborBytes)?.value?.let { ByteString(it.view) }

private class SegmentFold(item: CborValue, private val indexOffset: Int) {
    private val graph = Graph()
    private val header = try {
        unwrapHeader(item)
    } catch (err: CborDecodeException) {
        graph.diagnostics += Diagnostic("DamagedFrame", "invalid header: ${err.message}", indexOffset)
        null
    }
    private val folder = header?.let { Folder(graph, catalogFrom(it)) }
    private var expectedPrev = header?.byteField("id") ?: ByteString(byteArrayOf())
    private val frameIds = mutableListOf<ByteString>()

    init {
        if (header != null) checkHeader(header)
    }

    private fun checkHeader(header: CborMap) {
        val storedHeaderId = header.byteField("id")
        if (storedHeaderId == null || storedHeaderId != ByteString(headerId(header))) {
            graph.diagnostics += Diagnostic("DamagedFrame", "header self-hash mismatch", indexOffset)
        }
        val magic = header.getTextKey("gts")
        val version = header.getTextKey("v")
        if (magic.knownText(MAGIC) == null || version.asInt() != VERSION) {
            val detail = CborText(buildList {
                add("unsupported header magic/version ")
                appendCborSpelling(magic)
                add("/")
                appendCborSpelling(version)
            })
            graph.diagnostics += Diagnostic("DamagedFrame", detail, indexOffset)
        }
    }

    fun append(item: CborValue, absIndex: Int) {
        val folder = folder ?: return
        val frame = item as? CborMap
        if (frame == null) {
            folder.diag("DamagedFrame", "frame is not a map", absIndex)
            frameIds += ByteString(byteArrayOf())
            return
        }
        val storedId = frame.byteField("id")
        val computed = ByteString(contentId(frame))
        if (storedId != computed) {
            folder.diag("DamagedFrame", "frame self-hash mismatch", absIndex)
            folder.opaque(frame, frame.getTextKey("t") as? CborText ?: CborText(""), "damaged")
            expectedPrev = storedId ?: computed
            frameIds += expectedPrev
            return
        }
        val prev = frame.byteField("prev")
        if (prev != expectedPrev) folder.diag("BrokenChain", "prev does not match", absIndex)
        expectedPrev = computed
        frameIds += expectedPrev
        frame.getTextKey("sig")?.let { sig ->
            graph.signatures +=
                Signature(
                    frameId = computed.bytes,
                    kid = "",
                    status = if (sig is CborBytes) "unverified" else "invalid",
                    envelope = (sig as? CborBytes)?.value,
                )
        }
        folder.foldFrame(frame, absIndex)
    }

    fun finish(): Graph {
        if (header == null || folder == null) return graph
        graph.storedHeads += expectedPrev
        graph.snapshotMeta()
        graph.profileTexts += header.getTextKey("prof") as? CborText ?: CborText("generic")
        graph.segmentStreamable += layoutCheck(graph, header, folder, frameIds, indexOffset)
        return graph
    }
}

private fun layoutCheck(
    graph: Graph,
    header: CborMap,
    folder: Folder,
    frameIds: List<ByteString>,
    indexOffset: Int,
): StreamableInfo {
    val claimed = header.getTextKey("layout").knownText("streamable") != null
    val total = frameIds.size
    if (!claimed) return StreamableInfo(false, 0, 0)
    if (folder.indexRecords.isEmpty()) {
        graph.diagnostics +=
            Diagnostic(
                "StreamableLayoutError",
                "segment claims layout 'streamable' but carries no intact index footer (§3.3)",
            )
        return StreamableInfo(true, 0, total)
    }
    val last = folder.indexRecords.last()
    val relPos = last.pos - indexOffset
    val tail = total - relPos
    if (last.count != relPos - 1 || last.count < 1 || frameIds[last.count - 1] != last.head) {
        graph.diagnostics +=
            Diagnostic(
                "StreamableLayoutError",
                "index footer contradicts the frames it covers: count ${last.count} must name the frame immediately before the footer and head must be that frame's id (§3.3)",
                last.pos,
            )
    }
    for (event in folder.blobEvents) {
        val blobRel = event.pos - indexOffset
        if (blobRel <= last.count && !event.described) {
            graph.diagnostics +=
                Diagnostic(
                    "StreamableLayoutError",
                    "covered blob ${event.digest} delivered before its stream:digest description (catalog-before-payload, §3.3)",
                    event.pos,
                )
        }
    }
    return StreamableInfo.indexed(last.count, tail, last.head)
}

private fun isHeaderItem(item: CborValue): Boolean {
    val inner = if (item is CborTag) item.value else item
    val map = inner as? CborMap ?: return false
    return map.getTextKey("gts") != null && map.getTextKey("t") == null
}

private fun catalogFrom(header: CborMap): Map<Long, CborText> {
    val cat = header.getTextKey("cat") as? CborMap ?: return emptyMap()
    return cat.value.mapNotNull { (cid, entry) ->
        val n = cid.asInt()?.toLong() ?: return@mapNotNull null
        val map = entry as? CborMap ?: return@mapNotNull null
        n to (map.getTextKey("name") as? CborText ?: CborText(""))
    }.toMap()
}

private fun diagCodeFor(reason: String): String = if (reason == "missing-key") "MissingKey" else "UnknownCodec"

private data class InternKey(
    val type: Int,
    val a: CborText = CborText(""),
    val b: CborText = CborText(""),
    val c: CborText = CborText(""),
    val d: String = "",
    val segment: Int? = null,
    val reifier: Int? = null,
    val bnodeTid: Int? = null,
    val bnodeLabeled: Boolean? = null,
    val triple: Triple? = null,
    /**
     * Set only on the sentinel identity minted for a triple term that resolves through itself,
     * which keeps such a term distinct from every other (§7.3).
     */
    val cycleTid: Int? = null,
)

/**
 * Intern-key tag for a quoted-triple term.
 *
 * ONE tag for both wire forms: §7.8 defines triple-term equality as equality of the RESOLVED
 * subject, predicate and object, so a `"tt"` term and a legacy `"tt"`-less term that resolve to the
 * same triple are the same term. A key with a null [InternKey.triple] is the unresolvable term.
 */
private const val KEY_TRIPLE = 3

private class Unioner {
    val out = Graph()
    private val intern = mutableMapOf<InternKey, Int>()

    /**
     * Terms whose identity is currently being computed.
     *
     * A `reifies` row may name the very term that resolves through it — `(0, (2, 1, 1))` alongside
     * term `2 = k:3 rf=0` is constructible on the wire — so resolving a triple term's identity can
     * reach the term itself. Interning MUST terminate (§7.3): a self-reaching term gets its own
     * per-term sentinel identity instead of recursing. This cannot change the result for any input
     * that terminates without it, because the sentinel is only ever reached on a cycle.
     */
    private val resolving = mutableSetOf<Pair<Int, Int>>()

    fun mapTerm(segment: Graph, segmentIndex: Int, termId: Int): Int {
        val key = keyFor(segment, segmentIndex, termId)
        intern[key]?.let { return it }
        val term = segment.storedTerms[termId]
        val datatype = term.datatype?.let { mapTerm(segment, segmentIndex, it) }
        val reifier = term.reifier?.let { mapTerm(segment, segmentIndex, it) }
        val triple = term.triple?.let { mapTriple(segment, segmentIndex, it) }
        // Computed after dt/rf/tt mapping so out.storedTerms.size IS this term's id.
        val value =
            if (term.kind == TermKind.BNODE) {
                if (term.spelling.length > 0) CborText(listOf("s$segmentIndex.") + term.spelling.pieces) else CborText("s$segmentIndex._anon${out.storedTerms.size}")
            } else {
                term.spelling
            }
        out.storedTerms += StoredTerm(term.kind, value, datatype, term.languageText, reifier, term.direction, triple)
        val newId = out.storedTerms.lastIndex
        intern[key] = newId
        return newId
    }

    private fun mapTriple(segment: Graph, segmentIndex: Int, triple: Triple): Triple =
        Triple(
            mapTerm(segment, segmentIndex, triple.s),
            mapTerm(segment, segmentIndex, triple.p),
            mapTerm(segment, segmentIndex, triple.o),
        )

    private fun keyFor(segment: Graph, segmentIndex: Int, termId: Int): InternKey {
        val term = segment.storedTerms[termId]
        return when (term.kind) {
            TermKind.IRI -> InternKey(0, term.spelling)
            TermKind.LITERAL -> InternKey(1, term.spelling, segment.datatypeText(term), term.languageText ?: CborText(""), term.direction.orEmpty())
            TermKind.BNODE ->
                if (term.spelling.length > 0) {
                    InternKey(2, term.spelling, segment = segmentIndex, bnodeLabeled = true)
                } else {
                    InternKey(2, segment = segmentIndex, bnodeTid = termId)
                }
            // §7.3/§7.8: identity is the RESOLVED (s, p, o) — the term's own "tt" when it has
            // one, else the first binding of its legacy reifier. Keying on the resolution
            // rather than on the reifier id is what keeps two DISTINCT triple terms that share
            // one reifier id distinct through the union.
            TermKind.TRIPLE -> tripleKeyFor(segment, segmentIndex, termId)
        }
    }

    private fun tripleKeyFor(segment: Graph, segmentIndex: Int, termId: Int): InternKey {
        val self = segmentIndex to termId
        if (self in resolving) return InternKey(KEY_TRIPLE, segment = segmentIndex, cycleTid = termId)
        val resolved = segment.tripleOf(termId) ?: return InternKey(KEY_TRIPLE)
        resolving += self
        try {
            return InternKey(KEY_TRIPLE, triple = mapTriple(segment, segmentIndex, resolved))
        } finally {
            resolving -= self
        }
    }

    fun remapSuppression(segment: Graph, segmentIndex: Int, suppression: StoredSuppression): StoredSuppression {
        val n = segment.storedTerms.size
        val targets =
            suppression.targets.map { target ->
                val map = target as? CborMap ?: return@map target
                val kind = map.getTextKey("kind").knownText("frame", "blob", "term", "reifier", "quad")
                if (kind == "frame" || kind == "blob") return@map target
                CborMap(
                    map.value.map { (k, v) ->
                        val key = k.knownText("id", "q")
                        val remapped =
                            when {
                                (kind == "term" || kind == "reifier") && key == "id" -> {
                                    val tid = v.asInt()
                                    if (tid != null && tid < n) uint(mapTerm(segment, segmentIndex, tid)) else v
                                }
                                kind == "quad" && key == "q" && v is CborArray ->
                                    CborArray(
                                        v.value.map { x ->
                                            val tid = x.asInt()
                                            if (tid != null && tid < n) uint(mapTerm(segment, segmentIndex, tid)) else x
                                        },
                                    )
                                else -> v
                            }
                        k to remapped
                    },
                )
            }
        val by = suppression.by?.takeIf { it < n }?.let { mapTerm(segment, segmentIndex, it) }
        return suppression.copy(targets = targets, by = by)
    }
}

private fun unionSegments(segments: List<Graph>): Graph {
    val unioner = Unioner()
    val seenQuads = mutableSetOf<Quad>()
    for ((segmentIndex, segment) in segments.withIndex()) {
        for (quad in segment.quads) {
            val remapped =
                Quad(
                    unioner.mapTerm(segment, segmentIndex, quad.s),
                    unioner.mapTerm(segment, segmentIndex, quad.p),
                    unioner.mapTerm(segment, segmentIndex, quad.o),
                    quad.g?.let { unioner.mapTerm(segment, segmentIndex, it) },
                )
            if (seenQuads.add(remapped)) unioner.out.quads += remapped
        }
        for (reifier in segment.reifiers) {
            unioner.out.setReifier(
                unioner.mapTerm(segment, segmentIndex, reifier.rid),
                Triple(
                    unioner.mapTerm(segment, segmentIndex, reifier.spo.s),
                    unioner.mapTerm(segment, segmentIndex, reifier.spo.p),
                    unioner.mapTerm(segment, segmentIndex, reifier.spo.o),
                ),
                reifier.g?.let { unioner.mapTerm(segment, segmentIndex, it) },
            )
        }
        for (annotation in segment.annotations) {
            unioner.out.annotations +=
                AnnotationEntry(
                    unioner.mapTerm(segment, segmentIndex, annotation.s),
                    unioner.mapTerm(segment, segmentIndex, annotation.p),
                    unioner.mapTerm(segment, segmentIndex, annotation.o),
                    annotation.g?.let { unioner.mapTerm(segment, segmentIndex, it) },
                )
        }
        segment.blobs.forEach { unioner.out.setBlob(it.digest, it.contents) }
        segment.blobMeta.forEach { unioner.out.setBlobMeta(it.digest, it.meta) }
        segment.storedMeta.forEach { unioner.out.setMeta(it.key, it.value) }
        unioner.out.segmentMeta += segment.segmentMeta
        segment.storedSuppressions.forEach { unioner.out.storedSuppressions += unioner.remapSuppression(segment, segmentIndex, it) }
        unioner.out.storedOpaque += segment.storedOpaque
        unioner.out.signatures += segment.signatures
        unioner.out.diagnostics += segment.diagnostics
        unioner.out.storedHeads += segment.storedHeads
        unioner.out.profileTexts += segment.profileTexts
        unioner.out.segmentStreamable += segment.segmentStreamable
    }
    return unioner.out
}
