// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/** The own-fold labelling and the canonical check of a segment that claims the canonical form (P7 4). */

private val COUNTED_FINDINGS =
    setOf(
        "commit_count_mismatch",
        "commit_root_mismatch",
        "damaged_frame",
        "declared_order_violated",
        "forward_reference",
        "ill_formed_term",
        "malformed_value",
        "opaque_term",
        "position_constraint",
        "unreferenced_unit",
    )

private val UNCOUNTED_INDEX_REASONS = setOf("index_offsets", "index_locator", "index_digest")

/** What a canonical check judges: the segment, its content, its own fold, its rebuilt blobs and its labelling. */
class CanonicalInputs(
    val wire: WireSegment,
    val content: SegmentContent,
    val fold: ContentFold,
    val rebuilt: BlobSegment,
    val labelled: LabelledFold?,
)

private fun countedFinding(finding: ContentFinding): Boolean =
    finding.code in COUNTED_FINDINGS ||
        (finding.code == "index_claim_failed" && finding.reason !in UNCOUNTED_INDEX_REASONS) ||
        (finding.code == "missing_dependency" && (finding.reason == "chunk" || finding.reason == "value"))

private fun structureDifference(
    inputs: CanonicalInputs,
    header: Header,
    findings: List<ContentFinding>,
): StructureDifference? {
    val wire = inputs.wire
    val fold = inputs.fold
    val rebuilt = inputs.rebuilt
    val counted = LinkedHashSet<Int>(inputs.content.opaquePositions)
    for (finding in findings) if (finding.position != null && countedFinding(finding)) counted.add(finding.position)
    for (location in fold.blobs.lengthConflicts) counted.add(location.position)
    for (frame in wire.frames) if (frame.link.state == LinkState.HEALED) counted.add(frame.position)
    val frames = wire.frames.associateBy { it.position }
    val packs = HashMap<Int, List<PackMember>>()
    for ((position, blob) in inputs.content.blobs) if (blob is PackContent) packs[position] = blob.members
    val lengths = fold.blobs.entries.associate { it.name to it.length }
    val verified = LinkedHashMap<BlobName, WireBytes>()
    for (item in rebuilt.declarations) {
        if (item.length != lengths.getValue(item.name)) continue
        val body = item.source()
        if (body != null) verified[item.name] = body
    }
    val items =
        wire.items.mapIndexed { position, item ->
            val frame = frames[position]
            StructureItem(
                kind = StructureKind.of(item),
                size = item.end - item.offset,
                frameType = frame?.frameType,
                envelope = frame?.envelope as? Frame,
                decoded = frame?.payload?.decoded,
                packMembers = packs[position],
                countedFailure = position in counted,
            )
        }
    return checkStructure(
        header,
        items,
        StructureFold(fold.terms, fold.lines.lines, fold.records, fold.values, fold.blobs, verified, inputs.labelled != null),
    )
}

/** Judges the structure, labelling and storage levels of a claimed segment read whole (P7 4). */
fun canonicalLevels(
    inputs: CanonicalInputs,
    origins: Iterable<BlankOrigin>,
    findings: List<ContentFinding>,
    encoded: WireBytes?,
): CanonicalResult {
    val wire = inputs.wire
    val content = inputs.content
    val labelled = inputs.labelled
    val header = checkNotNull(wire.opener.header)
    val refusedPayloads = wire.frames.filter { payloadRefused(it) }.mapTo(LinkedHashSet()) { it.position }
    val refusedRebuilds = LinkedHashSet<BlobLocation>()
    for ((location, outcome) in inputs.rebuilt.rebuilds) if (outcome is RefusedRebuild) refusedRebuilds.add(location)
    val blobLocations = inputs.rebuilt.declarations.mapTo(HashSet()) { it.location }
    val formed = findings.any { it.reason == "total_formed" }
    var structureReason: UncheckedReason? = null
    var structure: StructureDifference? = null
    if (refusedPayloads.isNotEmpty() || refusedRebuilds.isNotEmpty() || formed) {
        structureReason = UncheckedReason.EXCEEDS_CAPACITY
    } else {
        structure = structureDifference(inputs, header, findings)
    }
    val indexPosition = content.indexDigests.keys.maxOrNull() ?: 0
    val indexDigest = content.indexDigests[indexPosition]
    val contentRefused =
        wire.frames.any { it.position in refusedPayloads && it.frameType != COMMIT && it.frameType != 15uL && it.frameType != PARITY }
    var labellingReason: UncheckedReason? = null
    var labelling: LabellingDifference? = null
    if (formed || contentRefused || (refusedRebuilds - blobLocations).isNotEmpty() || (indexPosition != 0 && indexDigest == null)) {
        labellingReason = UncheckedReason.EXCEEDS_CAPACITY
    } else if (labelled == null) {
        labellingReason = UncheckedReason.LABELLING_REFUSED
    } else {
        val fold = inputs.fold
        labelling =
            checkCanonicalLabelling(
                CanonicalFold(fold.terms, fold.lines.lines, fold.records, fold.values),
                labelled,
                origins,
                if (indexDigest == null) null else indexPosition to indexDigest.bytes,
            )
    }
    var difference: Difference? = structure
    if (labelling != null && (structure == null || labelling.position < structure.position)) difference = labelling
    return CanonicalResult(
        true,
        checked(structure, structureReason),
        checked(labelling, labellingReason),
        storageState(wire, encoded, refusedPayloads.isNotEmpty()),
        difference,
    )
}

/**
 * The storage level of a claimed segment read whole (P7-19, P7-20). `encoded` is the input of the read when the
 * reader holds the reference encoder, and null when it does not. A capacity rule gives `unchecked` with
 * `exceeds_capacity`. A stored form that differs from its canonical bytes is the check state `failed`, which
 * `read_encoding` writes as `differs`.
 */
fun storageState(segment: WireSegment, encoded: WireBytes?, refusedPayloads: Boolean): CheckState {
    if (refusedPayloads) return CheckState(CheckStatus.UNCHECKED, UncheckedReason.EXCEEDS_CAPACITY)
    if (encoded == null) return CheckState(CheckStatus.UNCHECKED, UncheckedReason.ENCODER_NOT_HELD)
    return CheckState(if (storageVerified(encoded, segment)) CheckStatus.VERIFIED else CheckStatus.FAILED)
}

/** The segment whose own fold is labelled: its ordinal, content, rebuilt blobs and the findings made before it. */
class OwnSegment(val ordinal: Int, val content: SegmentContent, val rebuilt: BlobSegment, val findingsAt: Int)

/**
 * Folds and labels one segment on its own and, when the segment claims the canonical form, judges its canonical
 * levels. The size admission, the labelling debit (tag 3) and the closing-index claims are made in Python's order.
 * A deferred canonical check debits its labelling run in the closing phase.
 */
fun ownLabelling(state: ReadState, own: OwnSegment, encoded: WireBytes?): Pair<LabellingReport?, CanonicalResult> {
    val ordinal = own.ordinal
    val segment = own.content
    val findings = state.findings
    val wireSegment = state.wire.segments[ordinal]
    val claimed = claimsCanonical(wireSegment)
    val declarations = own.rebuilt.declarations
    val size = foldedSize(listOf(ordinal to segment.graph.map { it.frame }), segment.records, declarations.size.toLong())
    var admitted = true
    try {
        state.labelling.checkSize(size)
    } catch (refused: FoldLabellingRefused) {
        findings.add(ContentFinding(ordinal, null, "labelling_refused", refused.reason.text))
        if (!claimed) return null to NOT_CLAIMED
        admitted = false
    }
    val ownFindings = ArrayList<ContentFinding>()
    val graph = checkNotNull(foldGraph(listOf(ordinal to segment.graph), state.source, if (claimed) ownFindings else null, own = true))
    val blobs = blobSet(declarations)
    val records =
        foldRecords(
            segment.records,
            recordScope(state.wire, graph.dictionaries, blobs),
            graph.pool,
            graph.lines.lines,
            RecordFoldOptions(checkReferents = false),
        )
    val labelled = if (admitted) labelFold(state.labelling, size, graph.foldContent(records, blobs), findings, ordinal) else null
    val report = labelled?.let { labellingReport(it) }
    val closing = segment.closingIndex
    if (labelled != null && closing != null) {
        val statistics =
            IndexStatistics(graph.lines.lines.size, recordBodies(records, blobs, graph.values).count(), labelled.blankPositions.size)
        for (reason in closing.disagrees(statistics, graph.predicates, labelled.contentDigest)) {
            findings.add(ContentFinding(ordinal, closing.position, "index_claim_failed", reason.text))
        }
    }
    if (!claimed) return report to NOT_CLAIMED
    ownFindings.addAll(findings.subList(own.findingsAt, findings.size))
    for (note in records.findings) ownFindings.add(ContentFinding(ordinal, note.location.position, note.code.text, note.reason))
    val canonical =
        canonicalLevels(
            CanonicalInputs(wireSegment, segment, graph.withRecords(blobs, records, declarations), own.rebuilt, labelled),
            blankOrigins(segment, graph.dictionaries.getValue(ordinal)).asIterable(),
            ownFindings,
            encoded,
        )
    // The check ran L1 on the own fold; its debit is made in the closing phase.
    if (labelled != null && canonical.labelling.state != CheckStatus.UNCHECKED) state.labelling.deferCanonical(labelled)
    return report to canonical
}
