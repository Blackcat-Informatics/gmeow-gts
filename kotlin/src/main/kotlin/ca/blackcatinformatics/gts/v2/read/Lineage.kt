// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Compare GTS v2 segment lineages and identify graph state runs. */

enum class LineageFinding {
    LINEAGE_BEGINS,
    HEAD,
    ORDINAL,
    ;

    val text: String get() = name.lowercase()
}

/** The P1 comparison and the first file ordinal of the P3 run, if defined. */
data class SegmentLineage(val checked: Boolean, val findings: List<LineageFinding>, val runStart: Int?)

private fun compare(current: WireSegment, previous: WireSegment?): Pair<Boolean, List<LineageFinding>> {
    val opener = current.opener
    if (opener.value is WireError) return Pair(false, emptyList())
    val declared = checkNotNull(opener.header).lineage
    if (declared == null) {
        return Pair(false, if (previous == null) emptyList() else listOf(LineageFinding.LINEAGE_BEGINS))
    }
    if (opener.identifier == null) return Pair(false, emptyList())
    if (previous == null) return Pair(false, listOf(LineageFinding.ORDINAL))
    val prior = previous.opener
    if (prior.value is WireError || previous.head == null) return Pair(false, emptyList())

    val findings = ArrayList<LineageFinding>()
    if (declared.previousHead != previous.head) findings.add(LineageFinding.HEAD)
    val priorLineage = checkNotNull(prior.header).lineage
    if (priorLineage != null && declared.ordinal != priorLineage.ordinal + 1uL) findings.add(LineageFinding.ORDINAL)
    return Pair(findings.isEmpty(), findings)
}

/** Compares each opener with its immediate predecessor, then derives its run. */
fun checkLineages(segments: List<WireSegment>): List<SegmentLineage> {
    val lineages = ArrayList<SegmentLineage>()
    var previous: WireSegment? = null
    for ((ordinal, segment) in segments.withIndex()) {
        val (checked, findings) = compare(segment, previous)
        val opener = segment.opener
        var runStart: Int? = null
        if (opener.value !is WireError && opener.identifier != null) {
            if (opener.kind == OpenerKind.RESYNC || checkNotNull(opener.header).lineage == null) {
                runStart = ordinal
            } else if (checked) {
                runStart = lineages.last().runStart
            }
        }
        lineages.add(SegmentLineage(checked, findings, runStart))
        previous = segment
    }
    return lineages
}
