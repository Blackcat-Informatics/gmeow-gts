// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.RegistryVersions
import java.math.BigInteger

/** The per-segment reading of whole-input content: commits, signatures and the frames the fold takes. */

private const val LAST_FRAME = 16uL

/** The inner type `pack` of `sealed_inner` (P8 6.6). */
private const val INNER_PACK = 9uL
private val UINT_BOUND: BigInteger = BigInteger.ONE.shiftLeft(64)

/** The step of the P7 procedure that produces every finding of a sealed frame: CONTENT (R11, P7 1.4 and step 3.6). */
const val SEALED_FINDING_STEP = 11

/** The lowercase word of a wire reason, as a finding gives it. */
fun WireReason.text(): String = name.lowercase()

/** The term id limit as a `uint`: a segment whose last id is reserved holds `2^64`, which the cutoff clamps. */
fun hiddenCutoff(nextId: BigInteger): ULong = if (nextId >= UINT_BOUND) UINT_MAX else nextId.toLong().toULong()

/** The commits of a segment: the position of the last valid one, the graph state candidates and every valid position. */
class CommitScan(val lastCommit: Int, val candidates: List<Pair<Int, ByteString>>, val valid: Set<Int>)

/** Checks the commits of a segment against its range root and reports the uncommitted tail (P5). */
fun commits(
    segment: WireSegment,
    ordinal: Int,
    opener: ByteArray,
    storedLimit: ULong,
    findings: MutableList<ContentFinding>,
): CommitScan {
    val history = RangeAccumulator(opener)
    var lastCommit = 0
    var tailStart = 0
    var tailCount = 0
    val candidates = ArrayList<Pair<Int, ByteString>>()
    val valid = LinkedHashSet<Int>()
    for (wireFrame in segment.frames) {
        val frame = wireFrame.envelope
        val position = wireFrame.position
        if (frame is Frame && frame.frameType == COMMIT && frame.content.view.size.toULong() <= storedLimit) {
            val decoder = Decoder(frame.content.bytes, 0)
            decoder.record(2)
            val count = decoder.uint()
            val root = decoder.bytes(32)
            val expected = history.root()
            val countHolds = count == expected.count - 1uL
            val rootHolds = root.contentEquals(expected.digest)
            if (!countHolds) findings.add(ContentFinding(ordinal, position, "commit_count_mismatch", count = expected.count - 1uL))
            if (!rootHolds) findings.add(ContentFinding(ordinal, position, "commit_root_mismatch"))
            if (countHolds && rootHolds && wireFrame.link.state != LinkState.BROKEN) {
                lastCommit = position
                valid.add(position)
                tailCount = 0
                if (wireFrame.payload.state == PayloadState.VERIFIED) {
                    candidates.add(position to checkNotNull(wireFrame.link.effectiveIdentifier))
                }
            }
        }
        val identifier = wireFrame.link.effectiveIdentifier
        if (identifier != null) {
            history.append(identifier.bytes)
            if (position != lastCommit && !wireFrame.index) {
                if (tailCount == 0) tailStart = position
                tailCount += 1
            }
        }
    }
    if (tailCount != 0) findings.add(ContentFinding(ordinal, tailStart, "uncommitted_tail", count = tailCount.toULong()))
    return CommitScan(lastCommit, candidates, valid)
}

/** The content bytes of a frame, from its envelope or, when the envelope failed, from the item bytes. */
fun rawContent(data: WireBytes, segment: WireSegment, wireFrame: WireFrame): WireBytes {
    val envelope = wireFrame.envelope
    if (envelope is Frame) return envelope.content.view
    val starts = frameFieldOffsets(data, segment.items[wireFrame.position].offset)
    return data.slice(starts[3], starts[4])
}

/** The `critical` flag of a frame, read from the item bytes when its envelope failed; null when it is not a boolean pair. */
fun rawCritical(data: WireBytes, segment: WireSegment, wireFrame: WireFrame): Boolean? {
    val envelope = wireFrame.envelope
    if (envelope is Frame) return envelope.critical
    val starts = frameFieldOffsets(data, segment.items[wireFrame.position].offset)
    if (starts[2] - starts[1] == 1L && starts[3] - starts[2] == 1L &&
        data.octet(starts[1]) in 0xF4..0xF5 && data.octet(starts[2]) in 0xF4..0xF5
    ) {
        return data.octet(starts[1]) == 0xF5
    }
    return null
}

/** The signatures of an ordinary frame that the stored-size capacity admits; P6 judges them even if another field is invalid. */
fun readSignatures(data: WireBytes, segment: WireSegment, frame: WireFrame, storedLimit: ULong, readerRegistry: ULong): List<Signature>? {
    return signaturesAt(data, segment.items[frame.position].offset, frame, storedLimit, checkNotNull(segment.opener.header).registryVersion > readerRegistry)
}

internal fun signaturesAt(data: WireBytes, offset: Long, frame: WireFrame, storedLimit: ULong, newer: Boolean): List<Signature>? {
    if (frame.transparent || frame.link.effectiveIdentifier == null) return null
    val envelope = frame.envelope
    if (envelope is Frame) return if (envelope.encodedSignaturesSize.toULong() <= storedLimit) envelope.signatures else null
    val starts = frameFieldOffsets(data, offset)
    val start = starts[starts.size - 2]
    val end = starts[starts.size - 1]
    if ((end - start).toULong() > storedLimit) return null
    return try {
        decodeSignatures(Decoder(data, start, ::FrameError), newer)
    } catch (_: FrameError) {
        null
    }
}

/** Records the finding of a content error; returns true when the error stops the fold (an unknown critical code). */
fun recordContentError(error: RuntimeException, ordinal: Int, position: Int, findings: MutableList<ContentFinding>): Boolean {
    when (error) {
        is UnknownContentCode -> {
            findings.add(ContentFinding(ordinal, position, "unsupported_critical"))
            return true
        }
        is FormedCapacityError -> findings.add(ContentFinding(ordinal, position, "exceeds_capacity", "total_formed", error.count))
        else -> findings.add(ContentFinding(ordinal, position, "malformed_value", (error as WireError).reason.text()))
    }
    return false
}

/** The opaque reason that a content error gives its frame (P2). */
fun errorReason(error: RuntimeException): OpaqueReason =
    when (error) {
        is UnknownContentCode -> OpaqueReason.UNSUPPORTED_CRITICAL
        is FormedCapacityError -> OpaqueReason.EXCEEDS_CAPACITY
        else -> OpaqueReason.MALFORMED
    }

/**
 * Checks the decoded payload of a `snapshot` frame at the frame boundary: exactly one two-element record `[role, body]`
 * with a registered role from 1 through 3, a closed P1 body and no trailing bytes (P10 4.1). A role outside 1 through 3
 * throws a [WireError] with `unregistered_value`.
 */
internal fun checkSnapshotPayload(decoded: WireBytes) {
    val decoder = Decoder(decoded, 0L)
    decoder.record(2)
    contentCode(decoder, 3uL, false)
    decoder.closedItem()
    if (decoder.offset != decoded.size) decoder.fail(WireReason.WRONG_LENGTH, decoder.offset)
}

/** Whether a limit of the reader refused the payload of a frame. */
fun payloadRefused(frame: WireFrame): Boolean = frame.payload.state == PayloadState.UNCHECKED && frame.payload.reason in PAYLOAD_LIMITS

/** The payload checks that a limit of the reader refuses; each is an `exceeds_capacity` reason. */
internal val PAYLOAD_LIMITS = setOf(PayloadReason.STORED_SIZE, PayloadReason.DECODED_SIZE, PayloadReason.TOTAL_DECODED, PayloadReason.NESTING_DEPTH)

/** The registry version 3 types that give `not_content` and stay in the prefix of a graph state when admitted. */
private val versionThreeNotContent =
    setOf(SNAPSHOT_FRAME, CERTIFICATION_FRAME, STRUCTURAL_INDEX, SUMMARY_FRAME, STATE_PAGE_FRAME, EXECUTABLE_FRAME, SOURCE_INDEX_FRAME)

private fun blocksStatePrefix(frame: WireFrame, registry: ULong): Boolean {
    if (frame.transparent) return false
    if (frame.link.state == LinkState.BROKEN) return true
    // Ordinary parity is damaged but remains not_content under P7.
    if (frame.frameType == LAST_FRAME) return false
    val envelope = frame.envelope
    if (envelope !is Frame || frame.payload.state != PayloadState.VERIFIED) return true
    return envelope.frameType !in 1uL until LAST_FRAME &&
        !(registry >= 3uL && (envelope.frameType == STRING_INDEX_FRAME || envelope.frameType in versionThreeNotContent))
}

/**
 * Judges the layout, claims and runs of a segment's sealed member indexes (P8 8.3). Runs after the fold: a pack
 * counts its members only when its inner frame passes the fold. A refused member index becomes opaque with
 * `malformed`; each failed claim or run is one `index_claim_failed` with the reason `sealed_members` (P8-44, P8-45).
 */
fun judgeSegmentMemberIndexes(ordinal: Int, segment: WireSegment, opened: OpenedSegment, content: SegmentContent): List<ContentFinding> {
    val packs = HashMap<Int, List<PackMember>>()
    for ((position, blob) in content.blobs) if (blob is PackContent) packs[position] = blob.members
    val views = ArrayList<FrameView>()
    var counted = 0
    for (frame in segment.frames) {
        val identified = !frame.transparent && frame.link.effectiveIdentifier != null
        val frameOrdinal = if (identified) counted else null
        if (identified) counted += 1
        val position = frame.position
        val innerType = opened.openedTypes[position]
        val resolved = innerType != null
        val isPack = innerType == INNER_PACK
        var packUnits: Map<Int, ByteString>? = null
        val members = packs[position]
        if (isPack && members != null) {
            packUnits = LinkedHashMap()
            for ((index, member) in members.withIndex()) {
                if (member.kind == MemberKind.CHUNK || member.kind == MemberKind.BLOB) packUnits[index] = ByteString(member.digest)
            }
        }
        views.add(
            FrameView(
                position,
                frameOrdinal,
                frame.transparent,
                sealed = frame.frameType == SEALED_FRAME,
                keyIndex = sealedKeyIndex(frame),
                resolved = resolved,
                isPack = isPack,
                packUnits = packUnits,
                isMemberIndex = opened.members.containsKey(position),
                memberIndex = opened.members[position],
            ),
        )
    }
    val judgement = judgeMemberIndexes(views)
    val found = ArrayList<ContentFinding>()
    for ((position, reason) in judgement.broken) {
        content.opaquePositions.add(position)
        content.opaqueReasons[position] = OpaqueReason.MALFORMED
        found.add(ContentFinding(ordinal, position, "malformed_value", reason, step = SEALED_FINDING_STEP))
    }
    // The claims take the step of their code (P7 1.4: index claims are step 19).
    for (position in judgement.claims) found.add(ContentFinding(ordinal, position, "index_claim_failed", "sealed_members"))
    return found
}

/** What a segment read needs: the input, the segment, its ordinal, the capacity, the shared findings and the reader's registry. */
class SegmentScan(
    val data: WireBytes,
    val segment: WireSegment,
    val ordinal: Int,
    val capacity: ContentCapacity,
    val findings: MutableList<ContentFinding>,
    val readerRegistry: ULong = DEFAULT_READER_REGISTRY,
) {
    val storedLimit: ULong get() = capacity.storedBytesPerFrame
    val forward: Boolean get() = capacity.forward
}

/** Reads the graph, record and blob frames of a segment, with the state that decides which stay opaque (P2, P7). */
internal fun readSegmentContent(scan: SegmentScan, formed: FormedBudget, lastCommit: Int, opening: SegmentOpening?): SegmentContent =
    SegmentReader(scan, formed, lastCommit, opening).read { _, _, admit -> admit() }

/**
 * Reads the content of a segment where [reach] runs at each frame before the fold takes it. `reach` receives the index of the
 * frame, the frame and its admission, which settles its payload and opens a sealed frame, and calls that at most once.
 */
internal fun readForwardSegment(
    scan: SegmentScan, formed: FormedBudget, lastCommit: Int, opening: SegmentOpening?,
    reach: (Int, WireFrame, () -> Unit) -> Unit,
): SegmentContent = SegmentReader(scan, formed, lastCommit, opening).read(reach)

private class SegmentReader(
    private val scan: SegmentScan,
    formed: FormedBudget,
    private val lastCommit: Int,
    private val opening: SegmentOpening?,
) {
    private val opened = opening?.result ?: OpenedSegment()
    private val segment = scan.segment
    private val ordinal = scan.ordinal
    private val findings = scan.findings
    private val headerRegistry: ULong = checkNotNull(segment.opener.header).registryVersion

    // A segment is read at the lower of its header version and the reader's registry (P1 2.7); a header above the
    // reader's registry is case (b).
    private val later = headerRegistry > scan.readerRegistry
    private val registry: ULong = minOf(headerRegistry, scan.readerRegistry)
    private val identifier: ByteString = checkNotNull(segment.opener.identifier)
    private val graph = GraphContent(formed, later)
    private val versions = RegistryVersions(headerRegistry, scan.readerRegistry)
    private val judge = PayloadJudge(versions, graph)
    private val content = SegmentContent()
    private val strings = if (registry >= 3uL) StringIndexStore(ordinal) else null
    private var arrivalCutoff = 0uL
    private val doubtAt =
        segment.items.indexOfFirst { it is DamagedRegion || (it is Item && it.kind == ItemKind.OPAQUE) }.let { if (it < 0) segment.items.size else it }
    private val summaryClaims = if (registry >= 3uL) SummaryStore(ordinal, doubtAt) else null
    private val sources = summaryClaims?.let { SourceStore(ordinal, it) }
    private var stopped = false
    private var hiddenBefore = 0uL

    // The reasons each frame's own decision sites give, before the segment-level ones.
    private val applies = HashMap<Int, MutableSet<OpaqueReason>>()
    private var stoppedAt: Int? = null
    private val checkedIndexes = LinkedHashMap<Int, IndexPayload>()

    // P8-28: a segment that holds a `keys` or `sealed` frame has no `index` frame. The header's `canonical` is then a
    // finding at position 0; each index frame is a malformed_value of forbidden_combination and is opaque with malformed.
    // A reader of version 2 or later holds the two types in a segment of every version (P1 2.6).
    private val sealedSegment = scan.readerRegistry >= 2uL && segment.frames.any { it.frameType == KEYS_FRAME || it.frameType == SEALED_FRAME }

    /** Whether a lost item, an opaque item or a damaged region, stands before the item at `position` (P3 2.8). */
    private fun afterLostItem(position: Int): Boolean = position >= doubtAt

    private fun mark(position: Int, reason: OpaqueReason) {
        applies.getOrPut(position) { LinkedHashSet() }.add(reason)
    }

    /** Settles the payload of a frame that the fold reaches, and opens it when it is sealed (P8 7.2). */
    private fun admit(at: Int, listed: WireFrame) {
        settle(listed)
        opening?.frame(at, listed, stopped)
        val inner = opened.inner[listed.position] ?: return
        settle(inner)
        if (inner.payload.state == PayloadState.UNCHECKED) opening?.refuseDepth(listed.position)
    }

    /**
     * Decides a provisional depth refusal of a frame after every frame before it (P1 6.3a, SHALLOW FINDINGS). A payload whose
     * refusal does not stand is verified, and the fold judges it as any other. A `stored_reference` follows its settled target
     * and is then judged by its own content rules (P1-40c).
     */
    private fun settle(frame: WireFrame) {
        if (frame.payload.refused == null) return
        if (frame.payload.inherited) frame.finishPayload()
        val payload = frame.payload
        val refused = payload.refused ?: return
        frame.payload =
            if (payload.inherited || refusalStands(frame, refused.view)) {
                payload.copy(refused = null)
            } else {
                PayloadCheck(PayloadState.VERIFIED, payload.storedMatches, decoded = refused)
            }
    }

    private fun refusalStands(frame: WireFrame, decoded: WireBytes): Boolean {
        val envelope = frame.envelope
        if (envelope !is Frame || frame.link.state == LinkState.BROKEN || (stopped && !frame.index)) return true
        val content = envelope.content.view
        if (summaryClaims != null && envelope.frameType == SUMMARY_FRAME) {
            try {
                summaryClaims.interval(content)
            } catch (_: ContentError) {
                return false
            }
        }
        return !judge.failsBeforeRefusal(JudgedFrame(envelope.frameType, content, envelope.decodedLength), decoded, stopped)
    }

    fun read(reach: (Int, WireFrame, () -> Unit) -> Unit): SegmentContent {
        if (sealedSegment && segment.opener.header?.canonical != null) {
            findings.add(ContentFinding(ordinal, 0, "malformed_value", "forbidden_combination"))
        }
        for ((at, listed) in segment.frames.withIndex()) {
            reach(at, listed) { admit(at, listed) }
            // An opened sealed frame is folded as its inner frame at its position (P8 6.7).
            frame(opened.inner[listed.position] ?: listed)
            observeOrdinary(listed)
        }
        checkIndexClaims()
        strings?.let { content.stringIndexes.addAll(it.indexes) }
        summaryClaims?.let { content.summaries.addAll(it.summaries) }
        sources?.let { content.sourceIndexes.addAll(it.indexes) }
        content.opaqueReasons.putAll(opaqueReasons())
        return content
    }

    private fun frame(frame: WireFrame) {
        val position = frame.position
        val kind = frame.frameType
        // An envelope that fails its grammar is a malformed value (P1, 2.2).
        if (frame.envelope is FrameError && !frame.endsAtPayload) mark(position, OpaqueReason.MALFORMED)
        val previousCutoff = hiddenBefore
        arrivalCutoff = previousCutoff
        if (frame.link.state == LinkState.BROKEN && !frame.transparent) hiddenBefore = hiddenCutoff(graph.nextId)
        val stoppedOrdinary = stopped && !frame.transparent && kind != LAST_FRAME
        if (content.firstIneligible == null && (stoppedOrdinary || blocksStatePrefix(frame, registry))) content.firstIneligible = position
        val decoded =
            if (frame.envelope is Frame && frame.link.state != LinkState.BROKEN) frame.payload.decoded else null
        if (kind == LAST_FRAME) {
            parityFrame(position, decoded)
            return
        }
        content.opaquePositions.add(position)
        if (kind == null || kind == 0uL) {
            mark(position, OpaqueReason.MALFORMED)
            return
        }
        if (kind == COMMIT) {
            if (decoded != null && !stopped) content.opaquePositions.remove(position)
            return
        }
        // Type 21 is a closing index under P8-28 wherever the reader holds it, whatever the segment's version.
        if (frame.index || (sealedSegment && isIndex(kind, scan.readerRegistry))) {
            indexFrame(frame, decoded?.view)
            return
        }
        if (registry >= 2uL && kind == KEYS_FRAME) {
            // A keys frame that P8-59 does not judge (stopped, unverified or broken) is not applied and is no fault of P8.
            if (position in opened.appliedKeys) {
                content.opaquePositions.remove(position)
            } else if (position in opened.malformedKeys) {
                mark(position, OpaqueReason.MALFORMED)
            }
            return
        }
        if (registry >= 2uL && kind == SEALED_FRAME) {
            sealedFrame(position)
            return
        }
        if (kind == STRING_INDEX_FRAME && scan.readerRegistry >= 3uL) {
            stringIndexFrame(frame, decoded)
            return
        }
        if (kind == SNAPSHOT_FRAME && scan.readerRegistry >= 3uL) {
            snapshotFrame(frame, decoded?.view)
            return
        }
        if (scan.readerRegistry >= 3uL && (kind == CERTIFICATION_FRAME || kind == SUMMARY_FRAME || kind == STATE_PAGE_FRAME || kind == EXECUTABLE_FRAME || kind == SOURCE_INDEX_FRAME)) {
            versionThreeFrame(frame, kind, decoded)
            return
        }
        if (kind > LAST_FRAME) {
            unknownType(frame)
            return
        }
        if (stopped) return
        if (kind <= 5uL) {
            graphFrame(frame, kind.toInt(), previousCutoff, decoded?.view)
        } else if (frame.envelope is Frame && decoded != null) {
            recordOrBlob(frame, kind, previousCutoff, decoded.view)
        }
    }

    /** Retains each ordinary frame, with the blob or pack it holds, for the comparison of the string indexes that name it (P5-23f). */
    private fun observeOrdinary(listed: WireFrame) {
        if (listed.transparent || listed.link.effectiveIdentifier == null) return
        val store = strings ?: return
        val unit = content.blobs.lastOrNull()?.takeIf { it.first == listed.position }?.second
        store.observe(listed.frameType, unit, afterLostItem(listed.position))
        val rows = content.graph.lastOrNull()?.takeIf { it.position == listed.position }?.frame?.contribution
        summaryClaims?.observe(listed.frameType, rows, arrivalCutoff, listed.position >= doubtAt)
        val records = content.records.lastOrNull()?.takeIf { it.location.position == listed.position }?.entries
        val folded = listed.position !in content.opaquePositions
        sources?.observe(listed.frameType, rows ?: records ?: unit, arrivalCutoff, folded, afterLostItem(listed.position))
    }

    /** Admits a `string_index` frame and records the finding of a failed grammar or a contradicted comparison (P5 4.6). */
    private fun stringIndexFrame(frame: WireFrame, decoded: ByteString?) {
        val store = strings
        val envelope = frame.envelope
        if (store == null || decoded == null || stopped || envelope !is Frame) return
        val position = frame.position
        try {
            val index = store.admit(position, checkNotNull(frame.link.effectiveIdentifier), envelope.content.view, decoded.view, afterLostItem(position))
            content.opaquePositions.remove(position)
            if (index.status == StringIndexStatus.CONTRADICTED) findings.add(ContentFinding(ordinal, position, "index_claim_failed", "string_index"))
        } catch (error: ContentError) {
            stringIndexFault(frame, error)
        } catch (error: UnknownContentCode) {
            if (later) {
                findings.add(ContentFinding(ordinal, position, "unknown_enumeration_value", "unknown_frame_type"))
                mark(position, OpaqueReason.UNKNOWN_FRAME_TYPE)
                if (content.firstIneligible == null && !frame.transparent) content.firstIneligible = position
            } else {
                // A code that the segment's own version does not hold is unregistered (P1 2.7).
                stringIndexFault(frame, ContentError(WireReason.UNREGISTERED_VALUE, error.offset))
            }
        }
    }

    private fun stringIndexFault(frame: WireFrame, error: ContentError) {
        recordContentError(error, ordinal, frame.position, findings)
        mark(frame.position, OpaqueReason.MALFORMED)
        if (content.firstIneligible == null && !frame.transparent) content.firstIneligible = frame.position
    }

    private fun parityFrame(position: Int, decoded: ByteString?) {
        if (position !in segment.parity.futureGeometry) return
        content.opaquePositions.add(position)
        mark(position, OpaqueReason.UNKNOWN_FRAME_TYPE)
        if (!stopped && decoded != null) {
            findings.add(ContentFinding(ordinal, position, "unknown_enumeration_value", "unknown_frame_type"))
        }
    }

    private fun failFrame(frame: WireFrame, position: Int) {
        if (content.firstIneligible == null && !frame.transparent) content.firstIneligible = position
    }

    private fun indexFrame(frame: WireFrame, decoded: WireBytes?) {
        val position = frame.position
        if (sealedSegment) {
            // P1-9: an item whose envelope already has its `malformed_value` gets no second one.
            if (frame.envelope !is FrameError && frame.payload.reason != PayloadReason.CODEC_CONSTRAINT) {
                findings.add(ContentFinding(ordinal, position, "malformed_value", "forbidden_combination"))
            }
            mark(position, OpaqueReason.MALFORMED)
            return
        }
        if (!stopped && frame.frameType != STRUCTURAL_INDEX && frame.envelope is Frame && frame.link.state != LinkState.BROKEN && payloadRefused(frame)) {
            content.indexDigests[position] = null
        }
        if (decoded == null) return
        val index =
            try {
                checkIndexPayload(decoded, versions, stopped, frame.frameType == STRUCTURAL_INDEX)
            } catch (error: WireError) {
                recordContentError(error, ordinal, position, findings)
                mark(position, errorReason(error))
                if (content.firstIneligible == null) content.firstIneligible = position
                return
            } catch (_: UnknownContentCode) {
                if (!stopped) findings.add(ContentFinding(ordinal, position, "unknown_enumeration_value", "unknown_frame_type"))
                mark(position, OpaqueReason.UNKNOWN_FRAME_TYPE)
                if (content.firstIneligible == null) content.firstIneligible = position
                return
            }
        checkedIndexes[position] = index
        if (!stopped) {
            content.opaquePositions.remove(position)
            if (index.contentDigest != null) content.indexDigests[position] = index.contentDigest
        }
    }

    /**
     * Judges the boundary of a `snapshot` frame (P7 R11, P10 4.1). The frame adds no fold content; its body is
     * interpreted only by a snapshot operation, so a valid frame is not opaque. A frame that `stopped` is not judged.
     */
    private fun snapshotFrame(frame: WireFrame, decoded: WireBytes?) {
        val position = frame.position
        if (decoded == null || stopped) return
        try {
            checkSnapshotPayload(decoded)
            // A valid snapshot is `not_content` (P7 1, rule 2): it is not opaque, as a valid commit is not.
            content.opaquePositions.remove(position)
        } catch (error: WireError) {
            contentFailure(frame, error)
        }
    }

    /**
     * Admits a `certification`, `summary`, `state_page`, `executable` or `source_index` frame at R11 (P11 1.1, P5 4.5, 4.7, P12-4). Each adds
     * nothing to the fold, so an admitted frame is not opaque; a generic read selects no page, opens no slot and runs
     * no guest. A frame that `stopped` is not judged.
     */
    private fun versionThreeFrame(frame: WireFrame, kind: ULong, decoded: ByteString?) {
        val envelope = frame.envelope
        if (decoded == null || stopped || envelope !is Frame) return
        val position = frame.position
        try {
            when (kind) {
                CERTIFICATION_FRAME -> {
                    val opener = segment.items[0]
                    checkCertificationPlacement(scan.data, opener.offset, opener.end, segment.items[position].offset)
                    checkCertificationPayload(decoded.view, opener.offset)
                    checkCertificationClosing(segment, position)
                }
                SUMMARY_FRAME -> admitSummary(frame, envelope, decoded)
                SOURCE_INDEX_FRAME -> admitSource(frame, envelope, decoded)
                else -> checkOperationFrame(kind, envelope.content.view, decoded.view, later)
            }
            content.opaquePositions.remove(position)
        } catch (error: ContentError) {
            versionThreeFault(frame, error)
        } catch (error: UnknownContentCode) {
            if (later) {
                findings.add(ContentFinding(ordinal, position, "unknown_enumeration_value", "unknown_frame_type"))
                mark(position, OpaqueReason.UNKNOWN_FRAME_TYPE)
                failFrame(frame, position)
            } else {
                // A code that the segment's own version does not hold is unregistered (P1 2.7).
                versionThreeFault(frame, ContentError(WireReason.UNREGISTERED_VALUE, error.offset))
            }
        }
    }

    private fun admitSummary(frame: WireFrame, envelope: Frame, decoded: ByteString) {
        val claims = checkNotNull(summaryClaims) { "a summary is read at registry version 3" }
        val position = frame.position
        val summary = claims.admit(position, checkNotNull(frame.link.effectiveIdentifier), envelope.content.view, decoded.view, arrivalCutoff)
        if (summary.rangeStatus == SummaryVerdict.CONTRADICTED) findings.add(ContentFinding(ordinal, position, "index_claim_failed", "summary_range"))
        if (summary.membershipStatus == SummaryVerdict.CONTRADICTED) findings.add(ContentFinding(ordinal, position, "index_claim_failed", "summary_membership"))
    }

    private fun admitSource(frame: WireFrame, envelope: Frame, decoded: ByteString) {
        val claims = checkNotNull(sources) { "a source index is read at registry version 3" }
        val index = claims.admit(frame.position, envelope.content.view, decoded.view, later)
        if (index.status == SummaryVerdict.CONTRADICTED) findings.add(ContentFinding(ordinal, frame.position, "index_claim_failed", "source_index"))
    }

    private fun versionThreeFault(frame: WireFrame, error: ContentError) {
        recordContentError(error, ordinal, frame.position, findings)
        mark(frame.position, OpaqueReason.MALFORMED)
        failFrame(frame, frame.position)
    }

    private fun sealedFrame(position: Int) {
        // A sealed frame that did not open stays opaque (P8 7.2, 3.6).
        if (opened.members[position] != null) {
            // An admitted member index gives the fold nothing; its layout is judged after the fold (P8 8.3),
            // which keeps it opaque when it is refused.
            content.opaquePositions.remove(position)
        }
        opened.reservations[position]?.let {
            content.graph.add(GraphAt(position, graph.read(1, it, null), afterLostItem(position), arrivalCutoff))
        }
        val reason = opened.reasons[position] ?: return
        mark(position, OpaqueReason.valueOf(reason.name))
        // An inner type that only a later version holds is critical (P8-33), so the fold of the segment stops.
        if (reason == SealedReason.UNSUPPORTED_CRITICAL) {
            findings.add(ContentFinding(ordinal, position, "unsupported_critical", step = SEALED_FINDING_STEP))
            stopFold(position)
            if (content.firstIneligible == null) content.firstIneligible = position
        }
    }

    private fun unknownType(frame: WireFrame) {
        val position = frame.position
        val critical = rawCritical(scan.data, segment, frame)
        // The version of the segment does not hold the type, or the envelope of a type that the reader holds
        // has another fault: the frame is malformed (P2-57).
        val held = checkNotNull(frame.frameType) <= lastFrameType(scan.readerRegistry)
        if (frame.envelope !is Frame && (!later || held)) return
        // The refusal of a type that the reader holds is the finding of the frame (P2-58).
        if (held && frame.payload.reason == PayloadReason.NESTING_DEPTH) return
        if (critical == true) {
            findings.add(ContentFinding(ordinal, position, "unsupported_critical", step = 4))
            mark(position, OpaqueReason.UNSUPPORTED_CRITICAL)
            stopFold(position)
        } else {
            mark(position, OpaqueReason.UNKNOWN_FRAME_TYPE)
            if (critical == false) {
                findings.add(ContentFinding(ordinal, position, "unknown_enumeration_value", "unknown_frame_type", step = 4))
            }
        }
    }

    private fun stopFold(position: Int) {
        stopped = true
        if (stoppedAt == null) stoppedAt = position
    }

    private fun graphFrame(frame: WireFrame, kind: Int, previousCutoff: ULong, decoded: WireBytes?) {
        val position = frame.position
        val raw = rawContent(scan.data, segment, frame)
        val graphFrame = graph.read(kind, if (raw.size.toULong() <= scan.storedLimit) raw else null, decoded)
        val error = graphFrame.error
        if (error != null) {
            stopped = recordContentError(error, ordinal, position, findings)
            mark(position, errorReason(error))
            if (stopped && stoppedAt == null) stoppedAt = position
            failFrame(frame, position)
        }
        val rows = graphFrame.contribution
        if (rows is DecodedTerms || rows is DecodedRows) content.opaquePositions.remove(position)
        if (rows is DecodedRows && rows.orderHolds == false) findings.add(ContentFinding(ordinal, position, "declared_order_violated"))
        content.graph.add(GraphAt(position, graphFrame, position >= doubtAt, if (scan.forward || position >= lastCommit) previousCutoff else 0uL))
    }

    private fun recordOrBlob(frame: WireFrame, kind: ULong, previousCutoff: ULong, decoded: WireBytes) {
        val position = frame.position
        val envelope = frame.envelope as Frame
        try {
            if (kind == 6uL || kind == 7uL) {
                val entries: List<Any> =
                    if (kind == 6uL) decodeBindings(envelope.content.view, decoded, later) else decodeSuppression(envelope.content.view, decoded, later)
                content.records.add(
                    RecordFrame(
                        RecordLocation(ordinal, position),
                        entries,
                        graph.nextId,
                        if (scan.forward || position >= lastCommit) previousCutoff else 0uL,
                        position >= doubtAt,
                    ),
                )
                content.opaquePositions.remove(position)
                return
            }
            val blob = decodeBlobContent(envelope, decoded, later)
            content.blobs.add(position to blob)
            content.opaquePositions.remove(position)
        } catch (error: WireError) {
            contentFailure(frame, error)
        } catch (error: UnknownContentCode) {
            contentFailure(frame, error)
        }
    }

    private fun contentFailure(frame: WireFrame, error: RuntimeException) {
        val position = frame.position
        stopped = recordContentError(error, ordinal, position, findings)
        mark(position, errorReason(error))
        if (stopped && stoppedAt == null) stoppedAt = position
        failFrame(frame, position)
    }

    private fun checkIndexClaims() {
        if (checkedIndexes.isEmpty()) return
        val rows = LinkedHashMap<Int, List<Row>>()
        for (event in content.graph) {
            val batch = event.frame.contribution
            if (batch is DecodedRows) rows[event.position] = batch.rows
        }
        val packs = LinkedHashMap<Int, List<PackMember>>()
        for ((position, blob) in content.blobs) if (blob is PackContent) packs[position] = blob.members
        val (prefixFindings, closing) =
            checkPrefixClaims(identifier.bytes, segment.frames, HeldContent(checkedIndexes, rows, packs, content.opaquePositions), scan.forward)
        content.closingIndex = closing
        for ((position, reason) in prefixFindings) findings.add(ContentFinding(ordinal, position, "index_claim_failed", reason.text))
    }

    private fun opaqueReasons(): Map<Int, OpaqueReason> {
        val frames = segment.frames.associateBy { it.position }
        val reasons = LinkedHashMap<Int, OpaqueReason>()
        for (position in content.opaquePositions.sorted()) {
            val frame = frames.getValue(position)
            val found = HashSet<OpaqueReason>(applies[position] ?: emptySet())
            if (frame.link.state == LinkState.BROKEN && !frame.transparent) found.add(OpaqueReason.CHAIN_BREAK)
            // P2-30 `stopped`: an earlier frame gave `unsupported_critical`.
            if (stoppedAt != null && position > checkNotNull(stoppedAt)) found.add(OpaqueReason.STOPPED)
            if (frame.payload.state == PayloadState.DAMAGED) {
                found.add(OpaqueReason.DAMAGED)
                // P1: a codec constraint is `malformed_value`, parity frames excepted.
                if (frame.payload.reason == PayloadReason.CODEC_CONSTRAINT && frame.frameType != LAST_FRAME) found.add(OpaqueReason.MALFORMED)
            } else if (frame.payload.reason == PayloadReason.UNKNOWN_CODEC) {
                found.add(OpaqueReason.UNKNOWN_CODEC)
            } else if (payloadRefused(frame)) {
                found.add(OpaqueReason.EXCEEDS_CAPACITY)
            }
            val reason = OpaqueReason.entries.firstOrNull { it in found }
            if (reason != null) {
                reasons[position] = reason
            } else {
                // `chain_break` is a reason of an ordinary frame alone, so a transparent frame with a broken link has none (P7 1.3).
                check(frame.transparent && frame.link.state == LinkState.BROKEN) { "opaque frame at position $position gives no P2 reason" }
                content.opaquePositions.remove(position)
            }
        }
        return reasons
    }
}
