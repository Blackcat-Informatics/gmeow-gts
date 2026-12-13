// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts

const val XSD_STRING = "http://www.w3.org/2001/XMLSchema#string"
const val RDF_LANG_STRING = "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString"
const val RDF_DIR_LANG_STRING = "http://www.w3.org/1999/02/22-rdf-syntax-ns#dirLangString"

fun isLiteralDirection(direction: String?): Boolean = direction == "ltr" || direction == "rtl"

enum class TermKind(val wire: Int) {
    IRI(0),
    LITERAL(1),
    BNODE(2),
    TRIPLE(3),
}

fun termKindFromWire(k: Int): TermKind =
    when (k) {
        1 -> TermKind.LITERAL
        2 -> TermKind.BNODE
        3 -> TermKind.TRIPLE
        else -> TermKind.IRI
    }

/**
 * An RDF term carried by append-order id (§7.1).
 *
 * [reifier] is the LEGACY reifier indirection (wire `"rf"`): it is retained so files written
 * before the self-describing form keep reading identically. [triple] is the quoted triple's OWN
 * `(s, p, o)` term-ids (wire `"tt"`) and is AUTHORITATIVE when present — `rdf:reifies` is not
 * functional in RDF 1.2, so a reifier id cannot identify a triple (§7.3).
 */
data class Term(
    val kind: TermKind,
    val value: String,
    val datatype: Int? = null,
    val lang: String? = null,
    val reifier: Int? = null,
    val direction: String? = null,
    val triple: Triple? = null,
)

internal data class StoredTerm(
    val kind: TermKind, val spelling: CborText, val datatype: Int?, val languageText: CborText?,
    val reifier: Int?, val direction: String?, val triple: Triple?,
) {
    private var native: Term? = null

    constructor(term: Term) : this(term.kind, CborText(term.value), term.datatype, term.lang?.let(::CborText), term.reifier, term.direction, term.triple) {
        native = term
    }

    fun bounded(): Term = native ?: Term(kind, spelling.value, datatype, languageText?.value, reifier, direction, triple).also { native = it }
}

/** The mutable native API projects values from the fold when a caller requests them. */
private class ProjectedList<S, T>(private val items: MutableList<S>, val project: (S) -> T, val store: (T) -> S) : AbstractMutableList<T>() {
    override val size: Int get() = items.size
    override fun get(index: Int): T = project(items[index])

    override fun add(index: Int, element: T) {
        items.add(index, store(element))
        modCount++
    }

    override fun set(index: Int, element: T): T = get(index).also { items[index] = store(element) }

    override fun removeAt(index: Int): T = get(index).also {
        items.removeAt(index)
        modCount++
    }

    override fun clear() {
        items.clear()
        modCount++
    }
}

data class Quad(
    val s: Int,
    val p: Int,
    val o: Int,
    val g: Int? = null,
)

data class Triple(
    val s: Int,
    val p: Int,
    val o: Int,
)

data class OpaqueNode(
    val id: ByteArray,
    val frameType: String,
    val reason: String,
    val sigStat: String = "none",
    val pubMeta: CborValue? = null,
    val recipients: List<CborValue> = emptyList(),
) {
    override fun equals(other: Any?): Boolean =
        other is OpaqueNode &&
            id.contentEquals(other.id) &&
            frameType == other.frameType &&
            reason == other.reason &&
            sigStat == other.sigStat &&
            pubMeta == other.pubMeta &&
            recipients == other.recipients

    override fun hashCode(): Int {
        var result = id.contentHashCode()
        result = 31 * result + frameType.hashCode()
        result = 31 * result + reason.hashCode()
        result = 31 * result + sigStat.hashCode()
        result = 31 * result + (pubMeta?.hashCode() ?: 0)
        result = 31 * result + recipients.hashCode()
        return result
    }
}

internal class StoredOpaque(
    val id: ByteString,
    private val frameType: CborText,
    val reason: CborText,
    private val sigStat: CborText,
    private val pubMeta: CborValue?,
    private val recipients: List<CborValue> = emptyList(),
) {
    private var native: OpaqueNode? = null

    constructor(node: OpaqueNode) : this(ByteString(node.id), CborText(node.frameType), CborText(node.reason), CborText(node.sigStat), node.pubMeta, node.recipients) {
        native = node
    }

    fun bounded(): OpaqueNode = native ?: OpaqueNode(id.bytes, frameType.value, reason.value, sigStat.value, pubMeta, recipients).also { native = it }
}

data class Suppression(
    val targets: List<CborValue>,
    val reason: String,
    val by: Int? = null,
)

internal data class StoredSuppression(val targets: List<CborValue>, val reason: CborText, val by: Int?) {
    private var native: Suppression? = null

    constructor(value: Suppression) : this(value.targets, CborText(value.reason), value.by) {
        native = value
    }

    fun bounded(): Suppression = native ?: Suppression(targets, reason.value, by).also { native = it }
}

class Diagnostic internal constructor(val code: String, internal val detailText: CborText, val frameIndex: Int? = null) {
    constructor(code: String, detail: String, frameIndex: Int? = null) : this(code, CborText(detail), frameIndex)

    val detail: String get() = detailText.value
    operator fun component1(): String = code
    operator fun component2(): String = detail
    operator fun component3(): Int? = frameIndex
    fun copy(code: String = this.code, frameIndex: Int? = this.frameIndex): Diagnostic = Diagnostic(code, detailText, frameIndex)
    fun copy(code: String = this.code, detail: String, frameIndex: Int? = this.frameIndex): Diagnostic = Diagnostic(code, detail, frameIndex)

    override fun equals(other: Any?): Boolean = other is Diagnostic && code == other.code && detailText == other.detailText && frameIndex == other.frameIndex
    override fun hashCode(): Int = (code.hashCode() * 31 + detailText.hashCode()) * 31 + frameIndex.hashCode()
    override fun toString(): String = "Diagnostic(code=$code, detail=$detail, frameIndex=$frameIndex)"
}

class Signature internal constructor(
    val frameId: ByteArray,
    val kid: String,
    val status: String,
    private val envelope: ByteString?,
) {
    constructor(frameId: ByteArray, kid: String, status: String, cose: ByteArray? = null) :
        this(frameId, kid, status, cose?.let(::ByteString))

    val cose: ByteArray? get() = envelope?.bytes

    operator fun component1(): ByteArray = frameId
    operator fun component2(): String = kid
    operator fun component3(): String = status
    operator fun component4(): ByteArray? = cose

    fun copy(frameId: ByteArray = this.frameId, kid: String = this.kid, status: String = this.status, cose: ByteArray? = this.cose): Signature =
        Signature(frameId, kid, status, cose)

    override fun equals(other: Any?): Boolean =
        other is Signature && frameId.contentEquals(other.frameId) && kid == other.kid && status == other.status &&
            envelope == other.envelope

    override fun hashCode(): Int {
        var result = frameId.contentHashCode()
        result = 31 * result + kid.hashCode()
        result = 31 * result + status.hashCode()
        return 31 * result + (envelope?.hashCode() ?: 0)
    }
}

class StreamableInfo private constructor(
    val claimed: Boolean, val covered: Int, val tail: Int, internal val headBytes: ByteString?,
) {
    constructor(claimed: Boolean = false, covered: Int = 0, tail: Int = 0, head: ByteArray? = null) :
        this(claimed, covered, tail, head?.let(::ByteString))
    constructor() : this(head = null)

    internal companion object {
        fun indexed(covered: Int, tail: Int, head: ByteString): StreamableInfo = StreamableInfo(true, covered, tail, head)
    }

    val head: ByteArray? get() = headBytes?.bytes
    operator fun component1(): Boolean = claimed
    operator fun component2(): Int = covered
    operator fun component3(): Int = tail
    operator fun component4(): ByteArray? = head

    fun copy(claimed: Boolean = this.claimed, covered: Int = this.covered, tail: Int = this.tail): StreamableInfo =
        StreamableInfo(claimed, covered, tail, headBytes)
    fun copy(claimed: Boolean = this.claimed, covered: Int = this.covered, tail: Int = this.tail, head: ByteArray? = this.head): StreamableInfo =
        StreamableInfo(claimed, covered, tail, head)

    override fun equals(other: Any?): Boolean =
        other is StreamableInfo && claimed == other.claimed && covered == other.covered && tail == other.tail && headBytes == other.headBytes

    override fun hashCode(): Int = ((claimed.hashCode() * 31 + covered) * 31 + tail) * 31 + headBytes.hashCode()
    override fun toString(): String = "StreamableInfo(claimed=$claimed, covered=$covered, tail=$tail, head=${head.contentToString()})"
}

data class MetaEntry(val key: String, val value: CborValue)

internal class StoredMeta(val key: CborText, val value: CborValue) {
    private var native: MetaEntry? = null

    constructor(entry: MetaEntry) : this(CborText(entry.key), entry.value) {
        native = entry
    }

    fun bounded(): MetaEntry = native ?: MetaEntry(key.value, value).also { native = it }
}

private fun metaEntries(entries: MutableList<StoredMeta>): MutableList<MetaEntry> =
    ProjectedList(entries, StoredMeta::bounded, ::StoredMeta)

/** A folded blob. Chunked inputs may exceed the capacity of one JVM byte array. */
class BlobEntry internal constructor(val digest: String, internal val contents: ByteString) {
    constructor(digest: String, data: ByteArray) : this(digest, ByteString(data))

    val data: ByteArray get() = contents.bytes
    val size: Long get() = contents.view.size

    operator fun component1(): String = digest
    operator fun component2(): ByteArray = data
    fun copy(digest: String = this.digest, data: ByteArray = this.data): BlobEntry = BlobEntry(digest, data)

    override fun equals(other: Any?): Boolean = other is BlobEntry && digest == other.digest && contents == other.contents
    override fun hashCode(): Int = 31 * digest.hashCode() + contents.hashCode()
}

data class BlobMetaEntry(val digest: String, val meta: CborValue)

data class ReifierEntry(val rid: Int, val spo: Triple, val g: Int? = null)

data class AnnotationEntry(val s: Int, val p: Int, val o: Int, val g: Int? = null)

class Graph {
    internal val storedTerms = mutableListOf<StoredTerm>()
    val terms: MutableList<Term> = ProjectedList(storedTerms, StoredTerm::bounded, ::StoredTerm)
    val quads: MutableList<Quad> = mutableListOf()
    val reifiers: MutableList<ReifierEntry> = mutableListOf()
    val annotations: MutableList<AnnotationEntry> = mutableListOf()
    val blobs: MutableList<BlobEntry> = mutableListOf()
    val blobMeta: MutableList<BlobMetaEntry> = mutableListOf()
    internal val storedMeta = mutableListOf<StoredMeta>()
    val meta: MutableList<MetaEntry> = metaEntries(storedMeta)
    internal val storedSuppressions = mutableListOf<StoredSuppression>()
    val suppressions: MutableList<Suppression> = ProjectedList(storedSuppressions, StoredSuppression::bounded, ::StoredSuppression)
    internal val storedOpaque = mutableListOf<StoredOpaque>()
    val opaque: MutableList<OpaqueNode> = ProjectedList(storedOpaque, StoredOpaque::bounded, ::StoredOpaque)
    val signatures: MutableList<Signature> = mutableListOf()
    val diagnostics: MutableList<Diagnostic> = mutableListOf()
    internal val storedHeads = mutableListOf<ByteString>()
    val segmentHeads: MutableList<ByteArray> = ProjectedList(storedHeads, ByteString::bytes, ::ByteString)
    internal val profileTexts = mutableListOf<CborText>()
    val segmentProfiles: MutableList<String> = ProjectedList(profileTexts, CborText::value, ::CborText)
    val segmentMeta: MutableList<List<MetaEntry>> = mutableListOf()
    val segmentStreamable: MutableList<StreamableInfo> = mutableListOf()

    /**
     * The FIRST folded triple bound to [rid], if any.
     *
     * `rdf:reifies` is not functional (§7.3), so this single-valued view exists only to resolve a
     * `"tt"`-less (legacy) triple term. Use [reifierTriples] for the full statement layer.
     */
    fun reifier(rid: Int): Triple? = reifiers.firstOrNull { it.rid == rid }?.spo

    /** Every DISTINCT triple bound to [rid], in file order (§7.3). */
    fun reifierTriples(rid: Int): List<Triple> = reifiers.filter { it.rid == rid }.map { it.spo }.distinct()

    /**
     * The `(s, p, o)` a quoted-triple term denotes (§7.3).
     *
     * The term's own `"tt"` is authoritative; a legacy `"tt"`-less term falls back to the FIRST
     * binding of its reifier so pre-`"tt"` files keep reading exactly as they did.
     */
    /**
     * Resolve the `(s, p, o)` a quoted-triple term denotes (§7.3).
     *
     * Resolution MUST terminate. A `reifies` row may name the very term that resolves through it,
     * so a term that reaches itself states NO triple for this walk and resolves to `null` — the
     * same answer an unbound triple term gives, which every projection renders as a fresh blank
     * node. Guarding here rather than inside each walk keeps the degradation at the RIGHT LEVEL:
     * the self-reaching term itself becomes the blank node, instead of resolving one step and
     * degrading a nested occurrence, which renders a different graph. A `"tt"` cannot cycle, since
     * its components name strictly smaller term-ids (§7.2).
     */
    fun tripleOf(termId: Int): Triple? {
        val term = storedTerms.getOrNull(termId) ?: return null
        term.triple?.let { return it }
        val spo = term.reifier?.let { reifier(it) } ?: return null
        val seen = mutableSetOf<Int>()
        if (listOf(spo.s, spo.p, spo.o).any { resolutionReaches(it, termId, seen) }) return null
        return spo
    }

    /** Does resolving [from] walk back to [anchor]? */
    private fun resolutionReaches(from: Int, anchor: Int, seen: MutableSet<Int>): Boolean {
        if (from == anchor) return true
        if (!seen.add(from)) return false
        val term = storedTerms.getOrNull(from) ?: return false
        if (term.kind != TermKind.TRIPLE) return false
        val spo = term.triple ?: term.reifier?.let { reifier(it) } ?: return false
        return listOf(spo.s, spo.p, spo.o).any { resolutionReaches(it, anchor, seen) }
    }

    /**
     * Append a reifier row unless the identical row is already present.
     *
     * `reifies` is a MULTI-VALUED statement layer: distinct triples on one reifier id all survive,
     * each keeping its own graph slot. Only a byte-identical repeat collapses (§7.8 set semantics).
     */
    fun setReifier(rid: Int, spo: Triple, g: Int? = null) {
        if (reifiers.any { it.rid == rid && it.spo == spo && it.g == g }) return
        reifiers += ReifierEntry(rid, spo, g)
    }

    fun setMeta(key: String, value: CborValue) = setMeta(CborText(key), value)

    internal fun setMeta(key: CborText, value: CborValue) {
        val idx = storedMeta.indexOfFirst { it.key == key }
        val entry = StoredMeta(key, value)
        if (idx >= 0) storedMeta[idx] = entry else storedMeta.add(entry)
    }

    internal fun snapshotMeta() {
        segmentMeta.add(metaEntries(storedMeta.toMutableList()))
    }

    fun setBlobMeta(digest: String, value: CborValue) {
        val idx = blobMeta.indexOfFirst { it.digest == digest }
        if (idx >= 0) {
            blobMeta[idx] = BlobMetaEntry(digest, value)
        } else {
            blobMeta += BlobMetaEntry(digest, value)
        }
    }

    fun setBlob(digest: String, data: ByteArray) = setBlob(digest, ByteString(data.copyOf()))

    internal fun setBlob(digest: String, data: ByteString) {
        val idx = blobs.indexOfFirst { it.digest == digest }
        if (idx >= 0) {
            blobs[idx] = BlobEntry(digest, data)
        } else {
            blobs += BlobEntry(digest, data)
        }
    }

    fun datatypeIri(term: Term): String = datatypeText(StoredTerm(term)).value

    internal fun datatypeText(term: StoredTerm): CborText {
        term.datatype?.let { dt ->
            return storedTerms.getOrNull(dt)?.spelling?.takeIf { it.length > 0 } ?: CborText(XSD_STRING)
        }
        return CborText(if ((term.languageText?.length ?: 0L) > 0) {
            if (isLiteralDirection(term.direction)) RDF_DIR_LANG_STRING else RDF_LANG_STRING
        } else {
            XSD_STRING
        })
    }
}
