// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString

/** Judge the labelling level of a GTS v2 canonical claim (P7 section 4.6). */

/** A readable blank dictionary entry and its terms frame's item position. */
data class BlankOrigin(val term: Int, val position: Int)

/** The check of a labelling difference: the stored labels or the content digest of the index. */
enum class LabellingCheck {
    LABELLING,
    CONTENT_DIGEST,
    ;

    val text: String get() = name.lowercase()
}

/** The first difference found on the canonical check's labelling level. */
data class LabellingDifference(override val position: Int, val check: LabellingCheck) : Difference

/** A term has no image in the fold under the stored-label permutation. */
private class MissingImage : RuntimeException()

private class ImageMap(
    private val pool: TermPool,
    private val ground: List<GroundTerm>,
    blanks: Map<Int, Int>,
) {
    private val knownGround = HashMap<GroundTerm, GroundRef>()
    private val known = HashMap<ResolvedLeaf, ResolvedLeaf>()

    init {
        for ((index, term) in ground.withIndex()) knownGround[term] = GroundRef(index)
        for ((ref, image) in blanks) known[TermRef(ref)] = TermRef(image)
    }

    fun leaf(root: ResolvedLeaf): ResolvedLeaf {
        val pending = arrayListOf(root)
        while (pending.isNotEmpty()) {
            val ref = pending.last()
            if (ref in known) {
                pending.removeAt(pending.lastIndex)
                continue
            }
            val value: Any = if (ref is TermRef) pool.term(ref.id) else ground[(ref as GroundRef).index]
            val image: ResolvedLeaf
            if (value is Triple || value is GroundTriple) {
                val children: List<ResolvedLeaf> =
                    if (value is Triple) {
                        listOf(TermRef(value.subject), TermRef(value.obj))
                    } else {
                        (value as GroundTriple).let { listOf(it.subject, it.obj) }
                    }
                val missing = children.filter { it !in known }
                if (missing.isNotEmpty()) {
                    pending.addAll(missing)
                    continue
                }
                val subject = known.getValue(children[0])
                val objectId = known.getValue(children[1])
                image =
                    if (value is Triple) {
                        check(subject is TermRef && objectId is TermRef)
                        val found = pool.lookup(Triple(subject.id, value.predicate, objectId.id))
                        (if (found == null) null else TermRef(found)) ?: throw MissingImage()
                    } else {
                        knownGround[GroundTriple(subject, (value as GroundTriple).predicate, objectId)] ?: throw MissingImage()
                    }
            } else if (value is Blank) {
                throw MissingImage()
            } else {
                image = ref
            }
            known[ref] = image
            pending.removeAt(pending.lastIndex)
        }
        return known.getValue(root)
    }

    fun term(ref: Int): Int {
        val image = leaf(TermRef(ref))
        check(image is TermRef)
        return image.id
    }

    fun suppression(entry: ResolvedSuppression): ResolvedSuppression =
        ResolvedSuppression(entry.kind, entry.terms.map { leaf(it) }, entry.graph?.let { leaf(it) }, entry.referent)
}

/** The own fold a canonical labelling check judges: its pool, lines, records and typed values. */
data class CanonicalFold(
    val pool: TermPool,
    val rows: Set<Row>,
    val records: RecordFold,
    val values: Set<Pair<Int, TypedValue>>,
)

private fun preservesFold(images: ImageMap, fold: CanonicalFold): Boolean {
    val rows = fold.rows
    val records = fold.records
    val values = fold.values
    return try {
        rows.all { remapRow(it, images::term) in rows } &&
            records.bindings.all { ResolvedBinding(images.leaf(it.term), it.referent) in records.bindings } &&
            records.suppression.all { images.suppression(it) in records.suppression } &&
            values.all { (ref, value) -> Pair(images.term(ref), value) in values }
    } catch (_: MissingImage) {
        false
    }
}

private fun labelDifference(fold: CanonicalFold, positions: Map<Int, Int>, dictionary: Iterable<BlankOrigin>): LabellingDifference? {
    val pool = fold.pool
    val stored = HashMap<ByteString, Int?>()
    for (ref in positions.keys) {
        val blank = pool.term(ref)
        check(blank is Blank)
        val label = ByteString(blank.label)
        stored[label] = if (label in stored) null else ref
    }
    val images = LinkedHashMap<Int, Int?>()
    for ((ref, position) in positions) images[ref] = stored[ByteString(CborOut.encode(position))]
    val moved = images.filter { (ref, image) -> image != ref }.keys
    if (moved.isEmpty()) return null
    val defined = HashMap<Int, Int>()
    for ((ref, image) in images) if (image != null) defined[ref] = image
    if (defined.size == images.size && preservesFold(ImageMap(pool, fold.records.groundTerms, defined), fold)) return null
    for (blankTerm in dictionary) {
        if (blankTerm.term in moved) return LabellingDifference(blankTerm.position, LabellingCheck.LABELLING)
    }
    throw IllegalArgumentException("canonical labelling requires the blank origins of the own fold")
}

/**
 * Checks an eligible own fold against its stored labels and last index digest. The caller supplies
 * blank origins in dictionary order and selects the eligible index and capacity state before calling
 * this check.
 */
fun checkCanonicalLabelling(
    fold: CanonicalFold,
    labelled: LabelledFold,
    dictionary: Iterable<BlankOrigin>,
    indexDigest: Pair<Int, ByteArray>?,
): LabellingDifference? {
    val difference = labelDifference(fold, labelled.blankPositions, dictionary)
    if (indexDigest != null) {
        val (position, digest) = indexDigest
        if (!digest.contentEquals(labelled.labelling.sequence.digest) && (difference == null || position < difference.position)) {
            return LabellingDifference(position, LabellingCheck.CONTENT_DIGEST)
        }
    }
    return difference
}
