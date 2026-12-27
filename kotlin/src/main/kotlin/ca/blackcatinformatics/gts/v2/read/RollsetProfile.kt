// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** The namespace of the PF-rollset vocabulary (PF-rollset section 2). */
internal const val ROLLSET_NS = "https://w3id.org/gts/pf/rollset#"

/** The number of checks that PF-rollset defines. */
internal const val ROLLSET_CHECKS = 6uL

/**
 * The checks of PF-rollset (section 3) over the default graph of the visible dataset of the fold of
 * the whole file. Check 1 judges the file as one node and stops the profile when it fails; checks 2
 * to 6 judge each node of type `rs:Member` and record its first failing check.
 */
internal fun rollsetChecks(read: ContentRead, output: ProfileFindings) {
    val fold = read.fold ?: return
    val checks = RollsetChecks(ProfileDataset(fold), fold)
    val catalogue = checks.catalogue()
    if (catalogue == null) {
        output.report(1, count = 1uL)
        return
    }
    checks.run(catalogue, output)
}

private class RollsetChecks(val data: ProfileDataset, val fold: ContentFold) {
    private val members: Set<Int> by lazy { data.members(ROLLSET_NS + "Member") }
    private val ordinals = HashMap<Int, ULong>()
    private val seen = HashMap<ULong, Int>()

    private fun objects(subject: Int, name: String): List<Int> = data.objects(subject, ROLLSET_NS + name)

    private fun iriText(ref: Int): String? = (fold.terms.term(ref) as? Iri)?.octets?.bytes?.decodeToString()

    private fun singleIri(subject: Int, name: String): String? = objects(subject, name).singleOrNull()?.let(::iriText)

    /** The datatype IRI of a literal object, or null when the object is not a typed literal. */
    private fun datatypeOf(ref: Int): String? = (fold.terms.term(ref) as? TypedLiteral)?.datatype

    private fun singleUint(subject: Int, name: String): ULong? =
        objects(subject, name).singleOrNull()?.let { data.value(it, 2)?.value as? ULong }

    private fun hasSingleKind(subject: Int, name: String, kind: Int): Boolean =
        objects(subject, name).singleOrNull()?.let { data.value(it, kind) } != null

    /** The one `rs:Catalogue` node, when it states one IRI `orderPredicate` and one IRI `orderDatatype`. */
    fun catalogue(): Pair<Int, String>? {
        val node = data.members(ROLLSET_NS + "Catalogue").singleOrNull() ?: return null
        singleIri(node, "orderPredicate") ?: return null
        return singleIri(node, "orderDatatype")?.let { node to it }
    }

    /** The value of `rs:binds` when it is `rs:content`, `rs:head` or `rs:bytes`. */
    private fun binds(member: Int): String? =
        objects(member, "binds").singleOrNull()?.let(::iriText)?.takeIf {
            it == ROLLSET_NS + "content" || it == ROLLSET_NS + "head" || it == ROLLSET_NS + "bytes"
        }

    /** Check 2 of a member the catalogue names: exactly one value of each statement, of its kind. */
    private fun hasForms(member: Int): Boolean =
        hasSingleKind(member, "ordinal", 2) &&
            hasSingleKind(member, "entryCount", 2) &&
            hasSingleKind(member, "head", 5) &&
            hasSingleKind(member, "fileDigest", 5) &&
            listOf("orderMin", "orderMax").all { name ->
                objects(member, name).singleOrNull()?.let { datatypeOf(it) } != null
            } &&
            binds(member) != null

    fun run(catalogue: Pair<Int, String>, output: ProfileFindings) {
        val (node, orderDatatype) = catalogue
        val attached = objects(node, "member").toSet()
        for (member in members) {
            if (member in attached && hasForms(member)) {
                singleUint(member, "ordinal")?.let { ordinals[member] = it }
            }
        }
        for (ordinal in ordinals.values) seen[ordinal] = (seen[ordinal] ?: 0) + 1

        val failed = HashMap<Int, Int>()
        for (member in members) {
            firstFailure(member, orderDatatype)?.let { failed[it] = (failed[it] ?: 0) + 1 }
        }
        for (check in failed.keys.sorted()) {
            output.report(check, count = failed.getValue(check).toULong())
        }
    }

    /** The first of checks 2 to 6 that `member` fails, or null when it passes all of them. */
    private fun firstFailure(member: Int, orderDatatype: String): Int? {
        val ordinal = ordinals[member] ?: return 2
        val total = members.size.toULong()
        if (ordinal !in 1uL..total || seen[ordinal] != 1) return 3
        val predecessors = objects(member, "predecessor")
        val predecessorHolds = if (ordinal == 1uL) {
            predecessors.isEmpty()
        } else {
            predecessors.singleOrNull()?.let { it in members && singleUint(it, "ordinal") == ordinal - 1uL } == true
        }
        if (!predecessorHolds) return 4
        val digests = objects(member, "contentDigest")
        val digestHolds = if (binds(member) == ROLLSET_NS + "content") {
            digests.singleOrNull()?.let { data.value(it, 5) } != null
        } else {
            digests.isEmpty()
        }
        if (!digestHolds) return 5
        val typed = listOf("orderMin", "orderMax").all { name ->
            objects(member, name).firstOrNull()?.let { datatypeOf(it) } == orderDatatype
        }
        return if (typed) null else 6
    }
}
