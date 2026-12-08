// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Encodes the typed file result of a read as the P7 `file_result` records. */

// Each table below is the code of one P2 enumeration, as its section 4 states it.
private val UNCHECKED: Map<String, Int> =
    mapOf(
        "unknown_codec" to 1,
        "exceeds_capacity" to 2,
        "labelling_refused" to 3,
        "encoder_not_held" to 4,
        "not_claimed" to 5,
        "access" to 6,
        "read_failed" to 7,
    )

private val OPAQUE: Map<String, Int> =
    mapOf(
        "damaged" to 1,
        "malformed" to 2,
        "unknown_frame_type" to 3,
        "unsupported_critical" to 4,
        "stopped" to 5,
        "chain_break" to 6,
        "exceeds_capacity" to 7,
        "unknown_codec" to 8,
        "missing_key" to 9,
    )

private val CANONICAL_CHECK_CODES: Map<String, Int> =
    mapOf(
        "header" to 1,
        "frame_sequence" to 2,
        "terms" to 3,
        "rows" to 4,
        "value_region" to 5,
        "blob_region" to 6,
        "bindings" to 7,
        "suppression" to 8,
        "commit" to 9,
        "index" to 10,
        "labelling" to 11,
        "content_digest" to 12,
    )

private fun linkCode(link: LinkState): Int = link.ordinal + 1

private fun storedCode(stored: StoredCheck): Int = stored.ordinal + 1

private fun reachedCode(reached: Reached): Int = reached.ordinal + 1

private fun pastCode(past: PastCheck): Int =
    when (past) {
        PastCheck.ABSENT -> 1
        PastCheck.MATCHES -> 2
        PastCheck.DIFFERS -> 3
        PastCheck.NOT_CHECKED -> 4
    }

private fun integrityCode(integrity: IntegrityState): Int = integrity.ordinal + 1

private fun authenticityCode(authenticity: Authenticity): Int = authenticity.ordinal + 1

private fun signatureStatusCode(status: SignatureStatus): Int = status.ordinal + 1

private fun rebuildCode(state: RebuildState): Int = state.ordinal + 1

/** Returns a `check_state` or a `storage_check_state` (`failed` is `differs`). */
private fun checkState(state: CheckState): List<Any?> =
    if (state.state == CheckStatus.UNCHECKED) {
        listOf(2, UNCHECKED.getValue(checkNotNull(state.reason).text))
    } else if (state.state == CheckStatus.VERIFIED) {
        listOf(1)
    } else {
        listOf(3)
    }

private fun checkText(difference: Difference): String =
    when (difference) {
        is StructureDifference -> difference.check.text
        is LabellingDifference -> difference.check.text
    }

private fun canonical(result: CanonicalResult): List<Any?> {
    val difference = result.firstDifference
    val first: List<Any?> = if (difference == null) listOf(1) else listOf(2, listOf(CANONICAL_CHECK_CODES.getValue(checkText(difference)), difference.position))
    return listOf(result.claimed, checkState(result.structure), checkState(result.labelling), checkState(result.storage), first)
}

private fun payload(state: TypedPayloadState): List<Any?> =
    when (state) {
        VerifiedPayload -> listOf(1)
        DamagedPayload -> listOf(2)
        is UncheckedPayload -> listOf(3, UNCHECKED.getValue(state.reason))
    }

private fun fold(state: FoldState): List<Any?> =
    when (state) {
        FoldedFrame -> listOf(1)
        NotContentFrame -> listOf(2)
        is OpaqueFold -> listOf(3, OPAQUE.getValue(state.reason.text))
    }

private fun rebuild(record: RebuildRecord): List<Any?> {
    val state: List<Any?> =
        if (record.state == RebuildState.INCOMPLETE) {
            listOf(2, REASON_CODES.getValue(checkNotNull(record.reason).text))
        } else {
            listOf(rebuildCode(record.state))
        }
    return listOf(optionOf(record.member), state)
}

private fun signature(signature: SignatureResult): List<Any?> =
    listOf(
        signatureStatusCode(signature.outcome.status),
        optionOf(signature.outcome.reason?.let { REASON_CODES.getValue(it.text) }),
        signature.algorithm,
        signature.keyId.bytes,
        signature.coverageFirst,
        signature.coverageEnd,
        signature.authenticated,
    )

private fun frame(frame: FrameResult, findings: List<FindingRecord>): List<Any?> =
    listOf(
        frame.position,
        frame.offset,
        frame.length,
        optionOf(frame.frameType),
        linkCode(frame.link),
        payload(frame.payload),
        optionOf(frame.stored?.let(::storedCode)),
        frame.signatures.map(::signature),
        fold(frame.fold),
        frame.rebuilds.map(::rebuild),
        findings.map(::finding),
    )

/** Returns a P2 `subject_kind`; a profile subject carries `check` `absent`. */
private fun subject(subject: Pair<ULong, ULong>): List<Any?> =
    if (subject.first == SUBJECT_PROFILE) listOf(subject.first, subject.second, listOf(1)) else listOf(subject.first, subject.second)

private fun finding(finding: FindingRecord): List<Any?> =
    listOf(
        finding.code,
        optionOf(finding.reason),
        optionOf(finding.subject?.let(::subject)),
        optionOf(finding.position),
        optionOf(finding.offset),
        optionOf(finding.length),
        optionOf(finding.count),
    )

private fun opener(opener: ResultOpener): List<Any?> =
    when (opener) {
        HeaderOpener -> listOf(1)
        is ResyncOpener -> listOf(2, reachedCode(opener.reached), opener.displaced, pastCode(opener.past), opener.marksIgnored)
    }

private fun segment(record: SegmentRecord): List<Any?> {
    val result = record.result
    return listOf(
        result.ordinal,
        result.offset,
        result.length,
        opener(result.opener),
        optionOf(result.headerIdentifier?.bytes),
        optionOf(result.registryVersion),
        optionOf(result.hashAlgorithm),
        optionOf(result.profile),
        integrityCode(result.integrity),
        authenticityCode(result.authenticity),
        result.anchoredFrames,
        result.committedFrames,
        result.authenticatedFrames,
        result.transparentFrames,
        canonical(result.canonical),
        optionOf(result.contentDigest?.bytes),
        record.frames.map { frame(it.result, it.findings) },
        record.findings.map(::finding),
    )
}

private fun visible(visible: Visible): List<Any?> =
    when (visible) {
        is CompleteVisibility -> listOf(1, visible.unauthenticatedSuppress)
        is IncompleteVisibility -> listOf(2, visible.unfoldedSuppress, visible.unopenedSealed, visible.unauthenticatedSuppress)
    }

/**
 * Returns the second-generation `file_result` (tag `2`) as its P7 record, ready for [CborOut.encode].
 * The first-generation tag is not encoded here: the typed reader does not produce it.
 */
fun encodeFile(file: FileResult): List<Any?> =
    listOf(
        2,
        file.segments.map(::segment),
        file.findings.map(::finding),
        optionOf(file.contentDigest?.bytes),
        visible(file.visible),
        file.end.code,
        file.leftOut,
    )
