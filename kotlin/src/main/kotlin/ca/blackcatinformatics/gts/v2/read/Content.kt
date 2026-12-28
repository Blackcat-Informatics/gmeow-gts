// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.NESTING_REFUSED_DEPTH

/** Whole-input graph and blob content reading for GTS v2. */

/** Reads the admitted file with the keys and work budget of this read. */
internal fun readContent(
    data: WireBytes,
    capacity: ContentCapacity,
    options: ReadInputs,
    setup: ReadSetup,
): ContentRead {
    val limits = WireLimits(capacity.itemsPerRead, capacity.storedBytesPerFrame, capacity.decodedBytesPerFrame, capacity.decodedBytesPerRead, capacity.forward, options.marks)
    val mayVerifyOrOpen = setup.verifier.heldKeys.isNotEmpty() || setup.sealing.segmentKeys.isNotEmpty() || setup.sealing.recipientSeeds.isNotEmpty()
    if (!capacity.forward || !mayVerifyOrOpen) {
        val wire = readWire(data, limits, options.readers == FIRST_AND_SECOND, options.registryVersion.toULong(), options.readFailure)
        return ContentReader(data, capacity, options, setup, wire).run()
    }
    val mayOpen = setup.sealing.segmentKeys.isNotEmpty() || setup.sealing.recipientSeeds.isNotEmpty()
    val wire = forwardWire(data, limits, options, if (mayOpen) ForwardDecoded() else null)
    return ContentReader(data, capacity, options, setup, wire).run()
}

/** A bundle shares the admitted keys and work budget. Each file has its own opening and fold state. */
internal class ReadSetup(
    val budget: WorkBudget,
    val verifier: SignatureVerifier,
    val sealing: ValidatedSealing,
    private val admission: List<ULong> = emptyList(),
) {
    /** Replay the original scans, ordering and key operations before opening a distinct child. */
    fun admitChild() {
        budget.boundary(KEY_INPUT_VALIDATION)
        for (units in admission) budget.debitUnsigned(CRYPTOGRAPHIC, KEY_INPUT_VALIDATION, "key_input", units)
    }
}

private fun differenceCheck(difference: Difference): String =
    when (difference) {
        is StructureDifference -> difference.check.text
        is LabellingDifference -> difference.check.text
    }

private data class FrameFold(val graph: GraphResult, val blobs: BlobSet, val records: RecordFold)

private class ContentReader(
    private val data: WireBytes,
    private val capacity: ContentCapacity,
    private val options: ReadInputs,
    setup: ReadSetup,
    private var wire: WireRead,
) {
    private val budget = setup.budget
    private val verifier = setup.verifier
    private var marks = honouredMarks(wire, options.marks)
    private var lineages = checkLineages(wire.segments)
    private val formed = FormedBudget(capacity.formedBytesPerRead)
    private val forwardWork = if (capacity.forward) ForwardWork(data, capacity, options.marks, setup, formed, wire) else null
    private val sealedRead = forwardWork?.sealing ?: SealedRead(budget, setup.sealing, HashMap(), wire.payloadBudget, capacity.decodedBytesPerFrame, options.registryVersion.toULong())
    private val blobRead = BlobRead(capacity.rebuiltBytesPerRead, !capacity.forward)
    private val labellingBudget = FoldLabellingBudget(capacity.labelledLines, capacity.labelledBytesPerRead, budget = budget)
    private val findings = ArrayList<ContentFinding>()
    private val state = ReadState(wire, blobRead, labellingBudget, findings)
    private val segments = LinkedHashMap<Int, SegmentContent>()
    private val coverageObservations = LinkedHashMap<Int, SegmentCoverage>()
    private val blobSegments = ArrayList<BlobSegment?>()
    private val candidateStates = HashMap<ByteString, MutableList<StatePrefix>>()
    private val authentication = ArrayList<SegmentAuthentication>()
    private val foldedSuppress = HashMap<Int, MutableList<Int>>()
    private val canonicalChecks = HashMap<Int, () -> CanonicalResult>()
    private val ownReports = ArrayList<LabellingReport?>(wire.segments.map { null })
    private val canonicalReports = ArrayList<CanonicalResult>(wire.segments.map { NOT_CLAIMED })
    // The offsets of the clear `suppress` and `sealed` frames that the fold folds.
    private val foldedSuppressItems = HashSet<Long>()
    private val foldedSealedItems = HashSet<Long>()
    private var suppressFrames = 0
    private var unauthenticated = 0
    private var runIsUsable = false
    private val opaqueReasons = LinkedHashMap<Pair<Int, Int>, OpaqueReason>()
    private val sealedPayloads = LinkedHashMap<Pair<Int, Int>, PayloadCheck>()
    private val lastCommits = LinkedHashMap<Int, Int>()
    private val validCommits = HashMap<Int, Set<Int>>()
    private val states = LinkedHashMap<ByteString, GraphState?>()

    fun run(): ContentRead {
        val result = collect()
        if (wire.payloadBudget.forwardTrace != null) {
            wire.payloadBudget.restore(sealedRead.payloadBudget.totalDecoded, sealedRead.payloadBudget.totalRefused)
            wire.payloadBudget.forwardTrace = null
        }
        return result.copy(
            usage = ReadUsage(wire.itemsDelimited, sealedRead.payloadBudget.totalDecoded, blobRead.rebuiltBytes, formed.used, labellingBudget.usedWeight),
            admittedKeys = verifier.inputs,
            stringIndexes = segments.values.flatMap { it.stringIndexes },
            summaries = segments.values.flatMap { it.summaries },
            sourceIndexes = segments.values.flatMap { it.sourceIndexes },
            evidence = ReadEvidence(data, capacity, options, verifier.inputs),
        )
    }

    private fun collect(): ContentRead {
        var ordinal = 0
        while (ordinal < wire.segments.size) {
            readCurrentSegment(ordinal)
            ordinal++
        }
        forwardWork?.through(data.size)
        forwardWork?.flush()
        wholeReadFindings()
        if (wire.segments.isEmpty() || wire.stopped) {
            if (capacity.forward) foldFrames(blobSegments.filterNotNull().flatMap { it.declarations })
            val coverage = closeFile()
            return ContentRead(
                wire,
                lineages,
                blobSegments,
                findings,
                null,
                authentication = authentication,
                ownLabelling = ownReports,
                coverage = coverage,
                canonical = canonicalReports,
                opaqueReasons = opaqueReasons,
                lastCommits = lastCommits,
                validCommits = validCommits,
                suppressFrames = suppressFrames,
                visibility = visibility(),
            )
        }
        return fileFold()
    }

    private fun readCurrentSegment(ordinal: Int) {
        val segment = wire.segments[ordinal]
        val progress = SegmentProgress(forwardWork?.let { SegmentOpening.create(segment, sealedRead) })
        val firstFinding = findings.size
        val initial = wire.payloadBudget.forwardTrace?.let { formed.snapshot() }
        try {
            readSegment(ordinal, segment, progress)
        } catch (cut: DecodedCorrection) {
            // Earlier segments are final. Reuse this segment's decided openings and signature outcomes.
            // The first changed wire refusal is sticky, so its corrected suffix is read once.
            val limits = WireLimits(capacity.itemsPerRead, capacity.storedBytesPerFrame, capacity.decodedBytesPerFrame, capacity.decodedBytesPerRead, true, options.marks)
            val changed = forwardWire(data, limits, options, ForwardDecoded(cut))
            wire = changed.copy(segments = wire.segments.take(ordinal) + changed.segments.drop(ordinal)).also {
                it.forwardRecoveries = changed.forwardRecoveries
                it.displacedChecks = changed.displacedChecks
            }
            state.wire = wire
            marks = honouredMarks(wire, options.marks)
            lineages = checkLineages(wire.segments)
            while (ownReports.size > ordinal) ownReports.removeLast()
            while (canonicalReports.size > ordinal) canonicalReports.removeLast()
            repeat(wire.segments.size - ordinal) { ownReports.add(null); canonicalReports.add(NOT_CLAIMED) }
            checkNotNull(forwardWork).continueWith(wire, cut)
            formed.restore(checkNotNull(initial))
            findings.subList(firstFinding, findings.size).clear()
            lastCommits.remove(ordinal)
            validCommits.remove(ordinal)
            val corrected = wire.segments[ordinal]
            check(corrected.opener.item.offset == segment.opener.item.offset) { "decoded refusal changed a decided opener" }
            for (at in 0 until progress.frames) {
                val old = segment.frames[at]
                val current = corrected.frames[at]
                check(segment.items[old.position].offset == corrected.items[current.position].offset) { "decoded refusal changed a decided frame" }
                current.payload = old.payload
                current.verifyPayload = null
            }
            progress.opening?.continueWith(corrected)
            readSegment(ordinal, corrected, progress)
        }
    }

    private fun readSegment(ordinal: Int, segment: WireSegment, progress: SegmentProgress) {
        val findingsAt = findings.size
        val header = segment.opener.header
        val identifier = segment.opener.identifier
        if (header == null || identifier == null) {
            forwardWork?.through(segment.resolvedAt)
            blobSegments.add(null)
            forwardWork?.afterChecks { closeSegment(ordinal, segment) }
            return
        }
        val deferred = wire.payloadBudget.forwardTrace != null
        val early = if (deferred) null else commits(segment, ordinal, identifier.bytes, capacity.storedBytesPerFrame, findings)
        val foldFindings = ArrayList<ContentFinding>()
        val opening = if (forwardWork == null) SegmentOpening.create(segment, sealedRead) else progress.opening
        val opened = opening?.result ?: OpenedSegment()
        // An honoured `hostile` mark of the scope this segment opens judges its terms frames and declarations by the totals of its limits (P7 2.1).
        val scoped = options.marks?.takeIf { scopeMarked(segment.opener) }
        formed.scope = scoped?.let { FormedBudget(it.formedBytesPerRead) }
        val segmentScan = SegmentScan(data, segment, ordinal, capacity, foldFindings, options.registryVersion.toULong())
        val outcomes = progress.outcomes
        val content = forwardWork?.readSegment(segmentScan, early?.lastCommit ?: 0, progress)
            ?: readForwardSegment(segmentScan, formed, checkNotNull(early).lastCommit, opened) { at, frame, stopped ->
                opening?.frame(at, frame, stopped)
            }
        if (deferred) segment.parity = checkParity(data, segment, wire.payloadBudget, true, options.registryVersion.toULong()).first
        val scan = early ?: commits(segment, ordinal, identifier.bytes, capacity.storedBytesPerFrame, findings)
        if (scan.lastCommit != 0) {
            lastCommits[ordinal] = scan.lastCommit
            validCommits[ordinal] = scan.valid
        }
        for (note in segment.parity.findings) {
            findings.add(ContentFinding(ordinal, note.position, note.code, note.reason, note.count, note.offset, note.length))
        }
        formed.scope = null
        suppressFrames += segment.frames.count { (it.envelope as? Frame)?.frameType == 7uL }
        suppressFrames += opened.inner.values.count { it.frameType == 7uL }
        findings.addAll(opened.findings.map { note ->
            ContentFinding(ordinal, note.position, note.code, note.reason, note.count, note.offset, note.length, SEALED_FINDING_STEP, note.subject)
        })
        findings.addAll(foldFindings)
        for ((position, check) in opened.payloads) sealedPayloads[ordinal to position] = check
        findings.addAll(judgeSegmentMemberIndexes(ordinal, segment, opened, content).filterNot { capacity.forward && it.code == "index_claim_failed" })
        for ((position, reason) in content.opaqueReasons) opaqueReasons[ordinal to position] = reason
        observeVisibility(ordinal, segment, content, opened)
        segments[ordinal] = content
        forwardWork?.afterChecks { closeSegment(ordinal, segment, outcomes) }
        eligibleStates(ordinal, content, scan)
        blobRead.scope(scoped?.rebuiltBytesPerRead)
        val rebuilt = blobRead.foldSegment(ordinal, content.blobs, header.hashAlgorithm, opened.inner.keys)
        blobRead.scope(null)
        blobSegments.add(rebuilt)
        for (note in rebuilt.findings) {
            // The findings of a rebuild and of a unit are produced by UNITS AND VALUES (R14), whatever the code.
            findings.add(ContentFinding(ordinal, note.location.position, note.code.text, note.reason?.text, note.count, step = if (note.code.text == "damaged_frame") 14 else null))
        }
        ownFold(ordinal, segment, content, rebuilt, findingsAt)
    }

    private fun authenticationFrames(segment: WireSegment, valid: Set<Int>): Iterable<AuthenticationFrame> =
        segment.frames.asSequence().map { frame ->
            AuthenticationFrame(
                frame.position,
                frame.frameType,
                frame.link,
                readSignatures(data, segment, frame, capacity.storedBytesPerFrame, options.registryVersion.toULong()),
                frame.transparent,
                frame.detached,
                frame.position in valid,
                frame.index,
            )
        }.asIterable()

    private fun observeVisibility(ordinal: Int, segment: WireSegment, content: SegmentContent, opened: OpenedSegment) {
        val folded = content.records.mapTo(HashSet()) { it.location.position }
        for (frame in segment.frames) {
            val position = frame.position
            val offset = segment.items[position].offset
            val inner = opened.inner[position]
            if ((inner ?: frame).frameType == 7uL) {
                if (position in folded) {
                    foldedSuppress.getOrPut(ordinal) { ArrayList() }.add(position)
                    if (inner == null) foldedSuppressItems.add(offset)
                }
            }
            // A sealed frame is folded when it is opened and the fold does not leave it opaque (P8 7.2).
            if (frame.frameType == SEALED_FRAME && position !in content.opaquePositions && (inner != null || position in opened.members)) {
                foldedSealedItems.add(offset)
            }
        }
    }

    /** P7 1.3 VISIBILITY, over the items of the whole file; `unopened_sealed` is 0 for a reader of version 1. */
    private fun visibility(): Visibility =
        Visibility(
            wire.suppressItems.count { it !in foldedSuppressItems },
            if (options.registryVersion.toULong() >= 2uL) wire.sealedItems.count { it !in foldedSealedItems } else 0,
            unauthenticated,
        )

    private fun eligibleStates(ordinal: Int, content: SegmentContent, scan: CommitScan) {
        val runStart = lineages[ordinal].runStart
        if (runStart == ordinal) {
            runIsUsable = true
        } else if (runStart == null) {
            runIsUsable = false
        }
        val firstIneligible = content.firstIneligible
        if (!runIsUsable) return
        checkNotNull(runStart)
        for ((position, identifier) in scan.candidates) {
            if (firstIneligible != null && position >= firstIneligible) break
            candidateStates.getOrPut(identifier) { ArrayList() }.add(StatePrefix(runStart, RecordLocation(ordinal, position)))
        }
        runIsUsable = firstIneligible == null
    }

    private fun ownFold(ordinal: Int, segment: WireSegment, content: SegmentContent, rebuilt: BlobSegment, findingsAt: Int) {
        if (capacity.forward) {
            // R15 and R22 are not run under `forward` (P7 3.7): no own fold, no labelling, no canonical check.
            if (claimsCanonical(segment)) canonicalReports[ordinal] = ACCESS_NOT_CHECKED
        } else if (!wire.stopped) {
            budget.boundary(OWN_FOLD_LABELLING)
            labellingBudget.judge = marks?.takeIf { ordinal in it.segments }?.limits
            val (report, check) =
                ownLabelling(state, OwnSegment(ordinal, content, rebuilt, findingsAt), if (options.holdsReferenceEncoder) data else null)
            labellingBudget.judge = null
            ownReports[ordinal] = report
            if (check != null) canonicalChecks[ordinal] = check
        } else if (claimsCanonical(segment)) {
            canonicalReports[ordinal] = if (wire.readFailure != null) READ_FAILED else ITEM_LIMIT
        }
    }

    private fun closeSegment(ordinal: Int, segment: WireSegment, outcomes: Map<Int, List<SignatureOutcome>>? = null) {
        val identifier = segment.opener.identifier
        val content = segments[ordinal]
        if (identifier == null || content == null) {
            authentication.add(SegmentAuthentication(emptyList(), emptySet(), 0, Authenticity.UNAUTHENTICATED))
            return
        }
        budget.boundary(SIGNATURE_VERIFICATION)
        val frames = authenticationFrames(segment, validCommits[ordinal].orEmpty())
        val authenticity = if (outcomes == null) {
            authenticateSegment(identifier.bytes, frames, verifier, budget)
        } else {
            authentication(frames, verifier) { position, _, _, record -> outcomes.getValue(position)[record] }
        }
        authentication.add(authenticity)
        val lastCommit = lastCommits[ordinal] ?: 0
        coverageObservations[ordinal] =
            SegmentCoverage(
                content.opaquePositions.size,
                lastCommit,
                authenticity.signatures.any { (position, results) -> position == lastCommit && results.any { it.authenticated } },
            )
        unauthenticated += foldedSuppress.remove(ordinal).orEmpty().count { it !in authenticity.authenticatedPositions }

        if (capacity.forward) return
        val check = canonicalChecks.remove(ordinal)
        budget.boundary(if (check == null) null else CANONICAL_CHECK)
        if (check == null) return
        val canonical = check()
        canonicalReports[ordinal] = canonical
        val difference = canonical.firstDifference
        if (difference != null) {
            findings.add(ContentFinding(ordinal, difference.position, "canonical_violated", differenceCheck(difference)))
        }
    }

    private fun closeFile(): ReadCoverage? {
        budget.boundary()
        if (!capacity.forward) {
            for ((ordinal, segment) in wire.segments.withIndex()) closeSegment(ordinal, segment)
        }
        budget.boundary()
        return fileCoverage(wire, coverageObservations)
    }

    private fun wholeReadFindings() {
        val decision = wire.opening.decision
        // P1: an input of zero bytes gives the finding `empty_input`, with no subject.
        if (decision == Dispatch.EMPTY_INPUT) findings.add(ContentFinding(null, null, "empty_input"))
        val limit = wire.itemLimitOffset
        val refused = wire.depthOffset
        if (refused != null) {
            // P1 6.3a, form 1: the terminal finding of the file is one byte at the refusal point.
            findings.add(ContentFinding(null, null, "exceeds_capacity", "nesting_depth", NESTING_REFUSED_DEPTH.toULong(), refused, 1))
        } else if (decision == Dispatch.ITEM_COUNT) {
            // The item limit stops the read before its first item: the input is refused.
            findings.add(ContentFinding(null, null, "exceeds_capacity", "item_count", 1uL, 0, data.size))
        } else if (limit != null) {
            // The item limit stops the read at the item that exceeds it; the finding counts the item that exceeds
            // the limit and gives the bytes left.
            findings.add(ContentFinding(null, null, "exceeds_capacity", "item_count", capacity.itemsPerRead + 1uL, limit, data.size - limit))
        }
        // The failed read stands in the file's list with the range asked for (P1 P1-73).
        wire.readFailure?.let { findings.add(ContentFinding(null, null, "read_failed", offset = it.offset, length = it.length)) }
        val firstItem = wire.opening.firstItem
        if (firstItem != null && decision is Dispatch) {
            // P2 `not_this_format` and `unsupported_generation`: the first item is the finding's subject, at offset 0
            // with its byte length.
            findings.add(ContentFinding(null, null, decision.text, offset = firstItem.offset, length = firstItem.end - firstItem.offset))
        }
    }

    private fun fileFold(): ContentRead {
        val declarations = blobSegments.filterNotNull().flatMap { it.declarations }
        val fileSize =
            foldedSize(
                segments.map { (ordinal, segment) -> ordinal to segment.graph.map { it.frame } },
                segments.values.flatMap { it.records },
                declarations.size.toLong(),
            )
        var fileSizeAdmitted = !capacity.forward
        labellingBudget.judge = marks?.limits
        if (fileSizeAdmitted) {
            try {
                labellingBudget.checkSize(fileSize)
            } catch (refused: FoldLabellingRefused) {
                findings.add(ContentFinding(null, null, "labelling_refused", refused.reason.text))
                fileSizeAdmitted = false
            }
        }
        val (graph, blobs, records) = foldFrames(declarations)
        budget.boundary(if (fileSizeAdmitted) FOLD_LABELLING else null)
        val labelled = if (fileSizeAdmitted) labelFold(labellingBudget, fileSize, graph.foldContent(records, blobs), findings, null) else null
        labellingBudget.judge = null
        val coverage = closeFile()
        return ContentRead(
            wire,
            lineages,
            blobSegments,
            findings,
            graph.withRecords(blobs, records, declarations, labelled),
            states.values.filterNotNull(),
            authentication,
            visibility(),
            ownReports,
            coverage,
            canonicalReports,
            opaqueReasons,
            sealedPayloads,
            lastCommits,
            validCommits,
            suppressFrames,
        )
    }

    /** R16: folds the frames read into the graph, the blob set and the records, and reports their findings. */
    private fun foldFrames(declarations: List<BlobDeclaration>): FrameFold {
        val graph = checkNotNull(foldGraph(segments.map { (ordinal, segment) -> ordinal to segment.graph }, state.source, findings))
        val blobs = blobSet(declarations)
        if (!capacity.forward) {
            for (location in blobs.lengthConflicts) findings.add(ContentFinding(location.segment, location.position, "conflicting_declaration"))
        }
        val records =
            foldRecords(
                segments.values.flatMap { it.records },
                recordScope(wire, graph.dictionaries, blobs),
                graph.pool,
                graph.lines.lines,
                RecordFoldOptions(resolveState = ::resolveState, forward = capacity.forward),
            )
        for (note in records.findings) {
            findings.add(ContentFinding(note.location.segment, note.location.position, note.code.text, note.reason))
        }
        return FrameFold(graph, blobs, records)
    }

    /** Resolves the graph state that a commit names at its first eligible occurrence (P3 run, P5 commit). */
    private fun resolveState(identifier: ByteString): Boolean {
        if (states.containsKey(identifier)) return states[identifier] != null
        for (prefix in candidateStates[identifier] ?: emptyList()) {
            val ordinals = prefix.firstSegment..prefix.commit.segment
            val stateGraph =
                foldGraph(ordinals.map { it to segments.getValue(it).graph }, state.source, findings, prefix) ?: continue
            val declarations =
                ordinals.flatMap { ordinal ->
                    blobSegments[ordinal]?.declarations.orEmpty()
                        .filter { prefix.includes(ordinal, it.location.position) }
                        .map { blobRead.stateDeclaration(it, prefix.boundary) }
                }
            val stateBlobs = blobSet(declarations)
            val stateRecords =
                foldRecords(
                    ordinals.flatMap { ordinal -> segments.getValue(ordinal).records.filter { prefix.includes(ordinal, it.location.position) } },
                    recordScope(wire, stateGraph.dictionaries, stateBlobs, prefix),
                    stateGraph.pool,
                    stateGraph.lines.lines,
                    RecordFoldOptions(checkReferents = false),
                )
            states[identifier] =
                GraphState(identifier, prefix.commit, prefix.firstSegment, stateGraph.withRecords(stateBlobs, stateRecords, declarations))
            return true
        }
        states[identifier] = null
        return false
    }
}
