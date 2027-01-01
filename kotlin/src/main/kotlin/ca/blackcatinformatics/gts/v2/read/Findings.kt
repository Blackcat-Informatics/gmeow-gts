// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Typed findings of the GTS v2 read result (P2 sections 5.1 and 6.1, P7 1.1). */

/** The finding codes of registry version 1 (P2, 5.1) and of the sealed frame's opening (P8 3.4). */
val FINDING_CODES: Map<String, Int> =
    mapOf(
        "empty_input" to 1,
        "not_this_format" to 2,
        "unsupported_generation" to 3,
        "unsupported_registry_version" to 4,
        "unknown_enumeration_value" to 5,
        "unsupported_critical" to 6,
        "malformed_value" to 7,
        "undelimitable_input" to 8,
        "torn_tail" to 9,
        "read_failed" to 10,
        "chain_break" to 11,
        "healed_link" to 12,
        "damaged_frame" to 13,
        "stored_check_mismatch" to 14,
        "commit_count_mismatch" to 15,
        "commit_root_mismatch" to 16,
        "uncommitted_tail" to 17,
        "index_claim_failed" to 18,
        "missing_dependency" to 19,
        "exceeds_capacity" to 20,
        "declared_order_violated" to 21,
        "forward_reference" to 22,
        "position_constraint" to 23,
        "ill_formed_term" to 24,
        "opaque_term" to 25,
        "labelling_refused" to 26,
        "canonical_violated" to 27,
        "suppression_unmatched" to 28,
        "binding_unanchored" to 29,
        "parity_damaged" to 30,
        "parity_mismatch" to 31,
        "parity_unexplained" to 32,
        "parity_stale" to 33,
        "repair_failed" to 34,
        "repaired" to 35,
        "unprotected_tail" to 36,
        "proof_malformed" to 37,
        "proof_failed" to 38,
        "proof_holds" to 39,
        "signature_invalid" to 40,
        "signature_unverified" to 41,
        "lineage_begins" to 42,
        "lineage_mismatch" to 43,
        "unreferenced_unit" to 44,
        "conflicting_declaration" to 45,
        "profile_violation" to 46,
        "conversion_stopped" to 47,
        "profile_not_checked" to 48,
        // The finding codes of registry version 2 that the opening of a sealed frame gives
        // (P8 3.4).
        "segment_key_not_held" to 49,
        "unwrap_failed" to 50,
        "key_conflict" to 51,
        "seal_failed" to 52,
        "seal_scope_violated" to 53,
    )

// The reasons of registry version 1 (P2, 6.1) and of the sealed frame's opening (P8 3.5).
val REASON_CODES: Map<String, Int> =
    mapOf(
        "unknown_codec" to 1,
        "unknown_frame_type" to 2,
        "not_deterministic" to 3,
        "wrong_type" to 4,
        "wrong_length" to 5,
        "out_of_range" to 6,
        "unregistered_value" to 7,
        "unordered_or_repeated" to 8,
        "inconsistent_counts" to 9,
        "forbidden_combination" to 10,
        "codec_constraint" to 11,
        "payload_digest" to 12,
        "decoded_length" to 13,
        "blob_length" to 14,
        "blob_digest" to 15,
        "decode_failed" to 16,
        "index_head" to 17,
        "index_root" to 18,
        "index_offsets" to 19,
        "index_digest" to 20,
        "index_members" to 21,
        "index_directory" to 22,
        "index_locator" to 23,
        "snapshot_locator" to 99,
        "chunk" to 24,
        "term" to 25,
        "value" to 26,
        "blob" to 27,
        "frame" to 28,
        "state" to 29,
        "decoded_size" to 30,
        "stored_size" to 31,
        "refusal_width" to 32,
        "refusal_limit" to 33,
        "quad" to 34,
        "reifier" to 35,
        "graph" to 36,
        "reifier_binding" to 37,
        "annotation" to 38,
        "binding" to 39,
        "data" to 40,
        "parity" to 41,
        "too_many_erasures" to 42,
        "verify_failed" to 43,
        "count" to 44,
        "length" to 45,
        "order" to 46,
        "inclusion" to 47,
        "consistency_old_root" to 48,
        "consistency_new_root" to 49,
        "consistency_diverged" to 50,
        "range" to 51,
        "consistency" to 52,
        "unknown_signature_algorithm" to 53,
        "key_not_held" to 54,
        "head" to 55,
        "ordinal" to 56,
        "key_mismatch" to 57,
        "value_length" to 58,
        "non_canonical_scalar" to 59,
        "small_order_key" to 60,
        "small_order_nonce" to 61,
        "equation_failed" to 62,
        "composite_classical_failed" to 63,
        "composite_post_quantum_failed" to 64,
        "header" to 65,
        "frame_sequence" to 66,
        "terms" to 67,
        "rows" to 68,
        "value_region" to 69,
        "blob_region" to 70,
        "bindings" to 71,
        "suppression" to 72,
        "commit" to 73,
        "index" to 74,
        "labelling" to 75,
        "content_digest" to 76,
        "source_damaged" to 77,
        "source_not_decodable" to 78,
        "unrepresentable_term" to 79,
        "unrepresentable_frame" to 80,
        "source_not_deterministic" to 81,
        "source_exceeds_capacity" to 82,
        "content_mismatch" to 83,
        "unknown_item_kind" to 84,
        "refusal_size" to 85,
        "total_decoded" to 86,
        "item_count" to 87,
        "state_unavailable" to 88,
        "total_rebuilt" to 89,
        "total_formed" to 90,
        "refusal_weight" to 91,
        "refusal_term_node" to 92,
        // The reasons of registry version 2 that a sealed frame's opening gives (P8 3.5)
        "padding" to 93,
        "sealed_ordinal" to 94,
        "sealed_members" to 95,
        "failed_openings" to 96,
        "aead" to 97,
        "commitment" to 98,
        // The first item deeper than the nesting limit in a root, for a reader of registry version 3 or later (P1 6.3a).
        "nesting_depth" to 100,
        // The reasons of registry version 3 that a payload reference, a summary and a string index give (P1 3.1a, P5 4.5, P5 4.6).
        "summary_range" to 101,
        "summary_membership" to 102,
        "reference_target" to 103,
        "string_index" to 104,
        "source_index" to 105,
    )

/**
 * A P7 `finding`; null stands for `absent`. `subject` is the (subject kind, subject value) pair and
 * `step` the step of the P7 procedure that produced the finding (P7 1.4, ORDER).
 */
data class FindingRecord(
    val code: Int,
    val reason: Int?,
    val position: Int?,
    val offset: Long?,
    val length: Long?,
    val count: ULong?,
    val subject: Pair<ULong, ULong>? = null,
    val step: Int = 0,
    val profileCheck: Int? = null,
)

// The step of the P7 procedure of section 3 that produces each finding code. A code that several
// steps produce takes the step of its commonest producer here, and the producers of the others state theirs.
private val STEPS: Map<String, Int> =
    mapOf(
        "empty_input" to 1,
        "not_this_format" to 1,
        "unsupported_generation" to 1,
        "undelimitable_input" to 2,
        "torn_tail" to 2,
        "read_failed" to 2,
        "unsupported_registry_version" to 3,
        "lineage_begins" to 3,
        "lineage_mismatch" to 3,
        "malformed_value" to 11,
        "unknown_enumeration_value" to 11,
        "unsupported_critical" to 11,
        "chain_break" to 5,
        "healed_link" to 5,
        "stored_check_mismatch" to 6,
        "damaged_frame" to 7,
        "parity_damaged" to 8,
        "parity_mismatch" to 8,
        "parity_unexplained" to 8,
        "parity_stale" to 8,
        "repair_failed" to 9,
        "repaired" to 9,
        "unprotected_tail" to 10,
        "declared_order_violated" to 11,
        "forward_reference" to 16,
        "position_constraint" to 16,
        "ill_formed_term" to 16,
        "opaque_term" to 16,
        "commit_count_mismatch" to 13,
        "commit_root_mismatch" to 13,
        "uncommitted_tail" to 13,
        "unreferenced_unit" to 14,
        "conflicting_declaration" to 16,
        "missing_dependency" to 17,
        "suppression_unmatched" to 17,
        "binding_unanchored" to 17,
        "labelling_refused" to 18,
        "index_claim_failed" to 19,
        // A clear frame that names a unit only sealed packs hold (P8-42) is judged with the units (P7 3.6).
        "seal_scope_violated" to 14,
        "signature_invalid" to 20,
        "signature_unverified" to 20,
        "profile_violation" to 21,
        "profile_not_checked" to 21,
        "canonical_violated" to 22,
    )

private val CAPACITY_STEPS: Map<String, Int> =
    mapOf(
        "item_count" to 2,
        "stored_size" to 7,
        "decoded_size" to 7,
        "total_decoded" to 7,
        "total_rebuilt" to 14,
        "total_formed" to 11,
        // A refusal in a decoded payload is the payload check's (R7); one in the wire framing states step 2 itself.
        "nesting_depth" to 7,
    )

/** Returns the step of the procedure that produces a finding of `code` and `reason`. */
fun findingStep(code: String, reason: String?): Int {
    if (code == "exceeds_capacity") return CAPACITY_STEPS[reason.toString()] ?: 11
    // An offsets item and an index locator are judged where they stand (R4).
    if (code == "index_claim_failed" && (reason == "index_offsets" || reason == "index_locator")) return 4
    // The claim of a snapshot locator is judged with the commits (R13).
    if (code == "index_claim_failed" && reason == "snapshot_locator") return 13
    // The items step (R4) judges the kind of an item. It also judges the frame type of an envelope, whose producer states the
    // step: the same reason for a value of a content record or of a payload is the content step's (R11).
    if (code == "unknown_enumeration_value" && reason == "unknown_item_kind") return 4
    // R14 produces the missing chunk of a rebuild, R16 the missing value of a term, R17 the other missing dependencies.
    if (code == "missing_dependency") return when (reason) { "chunk" -> 14; "value" -> 16; else -> 17 }
    return STEPS.getValue(code)
}

/** An `option(T)`: `[1]` when absent, else `[2, value]`. */
fun optionOf(value: Any?): List<Any?> = if (value == null) listOf(1) else listOf(2, value)

fun findingSubject(record: FindingRecord): List<Any?> = optionOf(record.subject?.let { (kind, code) ->
    if (kind == SUBJECT_PROFILE) listOf(kind, code, optionOf(record.profileCheck)) else listOf(kind, code)
})

private class SortKey(val record: FindingRecord) {
    val encoded: ByteArray =
        CborOut.encode(
            listOf(
                record.code,
                optionOf(record.reason),
                findingSubject(record),
                optionOf(record.position),
                optionOf(record.offset),
                optionOf(record.length),
                optionOf(record.count),
            ),
        )
}

private val SORT_ORDER: Comparator<SortKey> =
    Comparator<SortKey> { a, b -> a.record.step.compareTo(b.record.step) }
        .thenComparing { a, b -> (if (a.record.position == null) 0 else 1).compareTo(if (b.record.position == null) 0 else 1) }
        .thenComparing { a, b -> (a.record.position ?: 0).compareTo(b.record.position ?: 0) }
        .thenComparing { a, b -> java.util.Arrays.compareUnsigned(a.encoded, b.encoded) }

/** Sorts findings by step, then position (absent first), then encoding (P7 1.4). */
fun sortFindings(records: Iterable<FindingRecord>): List<FindingRecord> = records.map(::SortKey).sortedWith(SORT_ORDER).map { it.record }

/** The subject kind of a codec (P2, `subject_kind` tag 1). */
const val SUBJECT_CODEC: ULong = 1uL

/** The subject kind of a frame type (P2, `subject_kind` tag 2). */
const val SUBJECT_FRAME_TYPE: ULong = 2uL

/** The subject kind of a signature algorithm (P2, `subject_kind` tag 3). */
const val SUBJECT_ALGORITHM: ULong = 3uL

/** The subject kind of a profile (P2, `subject_kind` tag 4). */
const val SUBJECT_PROFILE: ULong = 4uL

/** The subject kind of an item kind (P2, `subject_kind` tag 5). */
const val SUBJECT_ITEM_KIND: ULong = 5uL

private const val PARITY_FRAME = 16uL

/**
 * Returns the typed subject of a finding whose subject this reader states: the frame type of the
 * frame at the finding's position and the profile of its segment's header.
 */
private fun subjectFor(read: ContentRead?, segment: Int?, finding: ContentFinding): Pair<ULong, ULong>? {
    if (read == null || segment == null) return null
    val wire = read.wire.segments[segment]
    if (finding.code == "unsupported_critical" ||
        (finding.code == "unknown_enumeration_value" && finding.reason == "unknown_frame_type")
    ) {
        val frame = wire.frames.firstOrNull { it.position == finding.position }
        val frameType = frame?.frameType
        if (frameType != null) return SUBJECT_FRAME_TYPE to frameType
    }
    if (finding.code == "profile_not_checked") {
        val profile = wire.opener.header?.profile
        if (profile != null) return SUBJECT_PROFILE to profile
    }
    return null
}

// The `exceeds_capacity` reasons whose item is the frame at the finding's position.
private val ITEM_TOTALS = setOf("total_rebuilt", "total_formed")

// The codes whose offset and length, when the finding states none, are those of the item at its position.
private val ITEM_CODES = setOf("malformed_value", "damaged_frame")

/**
 * Returns the typed record of a finding of the content read. The subject is stated when `read` is
 * given and the finding's subject is one this reader states. Throws [NoSuchElementException] when
 * the finding's code or reason is not one of the registries.
 */
fun findingRecord(finding: ContentFinding, read: ContentRead? = null): FindingRecord {
    var offset = finding.offset
    var length = finding.length
    val segment = finding.segment
    val position = finding.position
    if ((finding.code in ITEM_CODES || (finding.code == "exceeds_capacity" && finding.reason in ITEM_TOTALS)) &&
        read != null &&
        segment != null &&
        position != null &&
        offset == null
    ) {
        // The finding is reported with the bytes of the item at its position: the malformed item, the frame
        // whose blob fails its recipe, the frame that holds a refused declaration, or the `terms` frame refused
        // by the total formed length (P2 5.2).
        val item = read.wire.segments[segment].items[position]
        offset = item.offset
        length = item.end - item.offset
    }
    return FindingRecord(
        FINDING_CODES.getValue(finding.code),
        finding.reason?.let { REASON_CODES.getValue(it) },
        position,
        offset,
        length,
        finding.count,
        subject = finding.subject ?: subjectFor(read, segment, finding),
        step = finding.step ?: ownFoldStep(finding) ?: findingStep(finding.code, finding.reason),
    )
}

// A refused labelling is produced by OWN FOLD (R15) for the list of a segment and by LABELLING (R18) for the file's list.
private fun ownFoldStep(finding: ContentFinding): Int? = if (finding.code == "labelling_refused" && finding.segment != null) 15 else null

private val PAYLOAD_DAMAGE = setOf("decode_failed", "decoded_length", "payload_digest", "reference_target")

// The payload checks that a size limit refuses; each is an `exceeds_capacity` reason.
private val PAYLOAD_SIZE = setOf("stored_size", "decoded_size", "total_decoded", "nesting_depth")

private fun spanRecord(code: String, reason: String?, position: Int, span: Span): FindingRecord = extentRecord(code, reason, position, span.offset, span.end)

private fun extentRecord(code: String, reason: String?, position: Int, offset: Long, end: Long): FindingRecord =
    FindingRecord(
        FINDING_CODES.getValue(code),
        reason?.let { REASON_CODES.getValue(it) },
        position,
        offset,
        end - offset,
        null,
        step = findingStep(code, reason),
    )

/**
 * Returns the findings that the wire checks give one frame, then those of the read. The wire checks
 * are the link, the payload, the stored check and the signatures of the frame. A parity frame has its
 * own findings and none of these.
 */
fun frameFindings(read: ContentRead, segment: Int, frame: WireFrame): List<FindingRecord> {
    val item = read.wire.segments[segment].items[frame.position]
    val found = ArrayList<FindingRecord>()
    if (frame.frameType != PARITY_FRAME) {
        val reason = frame.payload.reason?.text
        var malformed: String? = null
        val envelope = frame.envelope
        if (envelope is FrameError && !frame.endsAtPayload) {
            malformed = wireText(envelope.reason)
        } else if (frame.payload.state == PayloadState.DAMAGED && reason == "codec_constraint") {
            malformed = reason
        }
        // The envelope and the codec constraint are the item's `malformed_value`; a content error at
        // the position is reported by the read itself.
        if (malformed != null &&
            read.findings.none { it.code == "malformed_value" && it.segment == segment && it.position == frame.position }
        ) {
            found.add(spanRecord("malformed_value", malformed, frame.position, item).copy(step = if (malformed == "codec_constraint") 7 else 4))
        }
        if (malformed == null && frame.link.state == LinkState.BROKEN) {
            found.add(spanRecord("chain_break", null, frame.position, item))
        } else if (frame.link.state == LinkState.HEALED) {
            found.add(spanRecord("healed_link", null, frame.position, item))
        }
        if (frame.payload.state == PayloadState.DAMAGED && reason in PAYLOAD_DAMAGE) {
            found.add(spanRecord("damaged_frame", reason, frame.position, item))
        }
        // The refusal that a `stored_reference` takes from its target is the target's finding (P1-40c).
        val own = !frame.payload.inherited
        if (own && frame.payload.state == PayloadState.UNCHECKED && reason in PAYLOAD_SIZE) {
            found.add(
                FindingRecord(
                    FINDING_CODES.getValue("exceeds_capacity"),
                    REASON_CODES.getValue(reason.toString()),
                    frame.position,
                    item.offset,
                    item.end - item.offset,
                    frame.payload.count,
                    step = findingStep("exceeds_capacity", reason),
                ),
            )
        }
        if (own && frame.payload.state == PayloadState.UNCHECKED && reason == "unknown_codec") {
            // The codec is the subject, and the payload check (R7) judges it.
            val codec = checkNotNull(frame.payload.codec) { "an unknown codec carries its codec" }
            found.add(
                FindingRecord(
                    FINDING_CODES.getValue("unknown_enumeration_value"),
                    REASON_CODES.getValue("unknown_codec"),
                    frame.position,
                    null,
                    null,
                    null,
                    subject = SUBJECT_CODEC to codec,
                    step = 7,
                ),
            )
        }
        if (frame.payload.storedMatches == false) {
            found.add(spanRecord("stored_check_mismatch", null, frame.position, item))
        }
    }
    val signatures = read.authentication[segment].signatures.toMap()[frame.position].orEmpty()
    for (signature in signatures) {
        val status = signature.outcome.status
        if (status != SignatureStatus.VALID) {
            found.add(
                FindingRecord(
                    FINDING_CODES.getValue("signature_${status.text}"),
                    REASON_CODES.getValue(checkNotNull(signature.outcome.reason).text),
                    frame.position,
                    null,
                    null,
                    null,
                    SUBJECT_ALGORITHM to signature.algorithm,
                    step = 20,
                ),
            )
        }
    }
    read.findings.filter { it.segment == segment && it.position == frame.position }.mapTo(found) { findingRecord(it, read) }
    return sortFindings(found)
}

private data class FramingSpan(val code: Int, val offset: Long, val end: Long)

private fun wireText(reason: WireReason): String = reason.name.lowercase()

private val FRAMING_FAILURES = setOf(FramingReason.TORN_TAIL, FramingReason.UNDELIMITABLE_INPUT)

private fun framingCode(reason: FramingReason): Int =
    FINDING_CODES.getValue(if (reason == FramingReason.TORN_TAIL) "torn_tail" else "undelimitable_input")

/**
 * Returns the framing findings of the file that no segment holds (P7 1.4, item 3): the `torn_tail`
 * and `undelimitable_input` of the bytes before the first opener and of the bytes that end a segment
 * where framing is lost.
 */
fun framingFindings(read: ContentRead): List<FindingRecord> {
    val boundaries = ArrayList<Boundary>()
    read.wire.opening.damagedPrefix?.let(boundaries::add)
    read.wire.segments.mapNotNullTo(boundaries) { it.framingFailure }
    val spans = LinkedHashSet<FramingSpan>()
    for (boundary in boundaries) {
        val failure = boundary.failure
        if (failure != null && failure in FRAMING_FAILURES) spans.add(FramingSpan(framingCode(failure), boundary.offset, boundary.end))
    }
    // A region that a parity resumption passed over is undelimitable too.
    for (segment in read.wire.segments) {
        for (item in segment.items) {
            if (item is DamagedRegion) spans.add(FramingSpan(FINDING_CODES.getValue("undelimitable_input"), item.offset, item.end))
        }
    }
    val found = ArrayList(spans.map { FindingRecord(it.code, null, null, it.offset, it.end - it.offset, null, step = 2) })
    return sortFindings(found)
}

/** The `exceeds_capacity` finding of the charge of a scan candidate that the total decoded length refuses (P2-82). */
fun totalDecodedRecord(position: Int, offset: Long, length: Long, count: ULong): FindingRecord =
    FindingRecord(
        FINDING_CODES.getValue("exceeds_capacity"),
        REASON_CODES.getValue("total_decoded"),
        position,
        offset,
        length,
        count,
        step = findingStep("exceeds_capacity", "total_decoded"),
    )

private val LINEAGE_REASONS = setOf(LineageFinding.HEAD, LineageFinding.ORDINAL)

// The closing reasons that are a false claim of an offsets item or of a locator.
private val CLAIM_REASONS = setOf(ClosingReason.INDEX_OFFSETS, ClosingReason.INDEX_LOCATOR, ClosingReason.SNAPSHOT_LOCATOR)

private fun segmentRecord(code: String, reason: String?): FindingRecord =
    FindingRecord(
        FINDING_CODES.getValue(code),
        reason?.let { REASON_CODES.getValue(it) },
        null,
        null,
        null,
        null,
        step = findingStep(code, reason),
    )

/** Returns the finding of an index claim that fails at an item of the segment. */
private fun claimRecord(reason: String, position: Int): FindingRecord =
    FindingRecord(
        FINDING_CODES.getValue("index_claim_failed"),
        REASON_CODES.getValue(reason),
        position,
        null,
        null,
        null,
        step = findingStep("index_claim_failed", reason),
    )

/** Returns the finding of an opaque item whose kind this reader does not know; its subject is the item's CBOR tag. */
private fun itemKindRecord(position: Int, tag: ULong?): FindingRecord =
    FindingRecord(
        FINDING_CODES.getValue("unknown_enumeration_value"),
        REASON_CODES.getValue("unknown_item_kind"),
        position,
        null,
        null,
        null,
        subject = SUBJECT_ITEM_KIND to checkNotNull(tag) { "an unknown item kind carries its tag" },
        step = findingStep("unknown_enumeration_value", "unknown_item_kind"),
    )

/**
 * Returns the findings that stand in the list of a segment (P7 1.4, item 2): the findings of the
 * opener, of the lineage, of an item that is not a frame, and the findings of the read that name no
 * frame of the segment.
 */
fun segmentFindings(read: ContentRead, segment: Int): List<FindingRecord> {
    val wire = read.wire.segments[segment]
    val found = ArrayList<FindingRecord>()
    val opener = wire.opener.value
    val header = wire.opener.header
    if (opener !is WireError && header != null) {
        if (header.registryVersion > read.wire.readerRegistry) {
            found.add(FindingRecord(FINDING_CODES.getValue("unsupported_registry_version"), null, null, null, null, null, step = 3))
        }
        for (label in read.lineages[segment].findings) {
            found.add(if (label in LINEAGE_REASONS) segmentRecord("lineage_mismatch", label.text) else segmentRecord(label.text, null))
        }
    } else if (opener is WireError) {
        val extent = wire.opener.item
        found.add(extentRecord("malformed_value", wireText(opener.reason), 0, extent.offset, extent.end).copy(step = 3))
    }
    val frames = wire.frames.mapTo(HashSet()) { it.position }
    // The items of a segment whose opener is not readable are delimited, not judged.
    val judged = opener !is WireError && wire.opener.identifier != null
    if (judged) {
        for ((position, wireItem) in wire.items.withIndex()) {
            if (wireItem !is Item || wireItem.kind != ItemKind.OPAQUE) continue
            val reason = wireItem.reason
            if (reason == ItemReason.UNKNOWN_ITEM_KIND) {
                found.add(itemKindRecord(position, wireItem.tag))
            } else if (reason != null) {
                found.add(spanRecord("malformed_value", reason.text, position, wireItem).copy(step = 4))
            }
        }
        for (note in wire.closing) {
            if (note.reason in CLAIM_REASONS) {
                found.add(claimRecord(note.reason.text, note.position))
            } else {
                found.add(spanRecord("malformed_value", note.reason.text, note.position, wire.items[note.position]).copy(step = 4))
            }
        }
    }
    for (refusal in wire.resyncRefusals) {
        // The refusal stands at the item that holds its offset, or at the next item when the offset
        // falls between items: the items that end by it come before.
        val position = wire.items.count { it.end <= refusal.offset }
        found.add(totalDecodedRecord(position, refusal.offset, RESYNC_MAX.toLong(), refusal.count))
    }
    for (refusal in wire.parityRefusals) {
        // The refusal of a parity candidate stands at the position that the next item would have.
        found.add(totalDecodedRecord(wire.items.count { it.end <= refusal.offset }, refusal.offset, refusal.length, refusal.count))
    }
    read.findings
        .filter { it.segment == segment && (it.position == null || it.position !in frames) }
        .mapTo(found) { findingRecord(it, read) }
    return sortFindings(found)
}
