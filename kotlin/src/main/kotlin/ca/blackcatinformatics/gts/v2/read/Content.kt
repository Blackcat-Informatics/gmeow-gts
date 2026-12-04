// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes

/** Whole-input graph and blob content reading for GTS v2. */

/** Reads the admitted file with the keys and work budget of this read. */
internal fun readContent(
    data: WireBytes,
    capacity: ContentCapacity,
    options: ReadInputs,
    setup: ReadSetup,
): ContentRead {
    val wire =
        readWire(
            data,
            WireLimits(capacity.itemsPerRead, capacity.storedBytesPerFrame, capacity.decodedBytesPerFrame, capacity.decodedBytesPerRead, capacity.forward, options.marks),
            options.readers == FIRST_AND_SECOND,
            options.registryVersion.toULong(),
            options.readFailure,
        )
    return ContentReader(data, capacity, options, setup, wire).run()
}

/** The state of a read after key admission and before reading the first file byte. */
internal class ReadSetup(val budget: WorkBudget, val verifier: SignatureVerifier, val sealing: ValidatedSealing)

private fun differenceCheck(difference: Difference): String =
    when (difference) {
        is StructureDifference -> difference.check.text
        is LabellingDifference -> difference.check.text
    }

private class ContentReader(
    private val data: WireBytes,
    private val capacity: ContentCapacity,
    private val options: ReadInputs,
    setup: ReadSetup,
    private val wire: WireRead,
) {
    private val budget = setup.budget
    private val verifier = setup.verifier
    private val sealedRead = SealedRead(budget, setup.sealing, HashMap(), wire.payloadBudget, capacity.decodedBytesPerFrame, options.registryVersion.toULong())
    private val marks = honouredMarks(wire, options.marks)
    private val lineages = checkLineages(wire.segments)
    private val formed = FormedBudget(capacity.formedBytesPerRead)
    private val blobRead = BlobRead(capacity.rebuiltBytesPerRead, !capacity.forward)
    private val labellingBudget = FoldLabellingBudget(capacity.labelledLines, capacity.labelledBytesPerRead, budget = budget)
    private val findings = ArrayList<ContentFinding>()
    private val state = ReadState(wire, ValueSource(blobRead), labellingBudget, findings)
    private val segments = LinkedHashMap<Int, SegmentContent>()
    private val coverageObservations = LinkedHashMap<Int, SegmentCoverage>()
    private val blobSegments = ArrayList<BlobSegment?>()
    private val candidateStates = HashMap<ByteString, MutableList<StatePrefix>>()
    private val authentication = ArrayList<SegmentAuthentication>()
    private val ownReports = ArrayList<LabellingReport?>(wire.segments.map { null })
    private val canonicalReports = ArrayList<CanonicalResult>(wire.segments.map { NOT_CLAIMED })
    private var unfolded = 0
    private var suppressFrames = 0
    private var unopened = 0
    private var unauthenticated = 0
    private var runIsUsable = false
    private val opaqueReasons = LinkedHashMap<Pair<Int, Int>, OpaqueReason>()
    private val sealedPayloads = LinkedHashMap<Pair<Int, Int>, PayloadCheck>()
    private val lastCommits = LinkedHashMap<Int, Int>()
    private val validCommits = HashMap<Int, Set<Int>>()
    private val states = LinkedHashMap<ByteString, GraphState?>()

    fun run(): ContentRead {
        val result = collect()
        return result.copy(
            usage = ReadUsage(wire.itemsDelimited, wire.payloadBudget.totalDecoded, blobRead.rebuiltBytes, formed.used, labellingBudget.usedWeight),
            admittedKeys = verifier.inputs,
        )
    }

    private fun collect(): ContentRead {
        for ((ordinal, segment) in wire.segments.withIndex()) readSegment(ordinal, segment)
        val coverage = fileCoverage(wire, coverageObservations)
        wholeReadFindings()
        if (wire.segments.isEmpty() || wire.stopped) {
            budget.boundary()
            labellingBudget.flushCanonical()
            budget.boundary()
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
            )
        }
        return fileFold(coverage)
    }

    private fun readSegment(ordinal: Int, segment: WireSegment) {
        val findingsAt = findings.size
        val header = segment.opener.header
        val identifier = segment.opener.identifier
        if (header == null || identifier == null) {
            blobSegments.add(null)
            authentication.add(SegmentAuthentication(emptyList(), emptySet(), 0, Authenticity.UNAUTHENTICATED))
            // A `suppress` frame item of a segment whose opener is not readable is delimited and never folded (P7 1.3 VISIBILITY).
            unfolded += segment.items.count { it is Item && it.kind == ItemKind.FRAME && suppressItem(it) }
            return
        }
        val scan = commits(segment, ordinal, identifier.bytes, capacity.storedBytesPerFrame, findings)
        if (scan.lastCommit != 0) {
            lastCommits[ordinal] = scan.lastCommit
            validCommits[ordinal] = scan.valid
        }
        for (note in segment.parity.findings) {
            findings.add(ContentFinding(ordinal, note.position, note.code, note.reason, note.count, note.offset, note.length))
        }
        val opened = openSegment(segment, sealedRead)
        suppressFrames += segment.frames.count { (it.envelope as? Frame)?.frameType == 7uL }
        suppressFrames += opened.inner.values.count { it.frameType == 7uL }
        for (note in opened.findings) {
            findings.add(
                ContentFinding(ordinal, note.position, note.code, note.reason, note.count, note.offset, note.length, SEALED_FINDING_STEP, note.subject),
            )
        }
        for ((position, check) in opened.payloads) sealedPayloads[ordinal to position] = check
        // An honoured `hostile` mark of the scope this segment opens judges its terms frames and declarations by the totals of its limits (P7 2.1).
        val scoped = options.marks?.takeIf { scopeMarked(segment.opener) }
        formed.scope = scoped?.let { FormedBudget(it.formedBytesPerRead) }
        val content = readSegmentContent(SegmentScan(data, segment, ordinal, capacity, findings, options.registryVersion.toULong()), formed, scan.lastCommit, opened)
        formed.scope = null
        findings.addAll(judgeSegmentMemberIndexes(ordinal, segment, opened, content).filterNot { capacity.forward && it.code == "index_claim_failed" })
        for ((position, reason) in content.opaqueReasons) opaqueReasons[ordinal to position] = reason
        val registry = minOf(header.registryVersion, options.registryVersion.toULong())
        budget.boundary()
        val authenticity = authenticateSegment(identifier.bytes, authenticationFrames(segment, scan.valid), verifier, budget)
        authentication.add(authenticity)
        coverageObservations[ordinal] =
            SegmentCoverage(
                content.opaquePositions.size,
                scan.lastCommit,
                authenticity.signatures.any { (position, results) -> position == scan.lastCommit && results.any { it.authenticated } },
            )
        countVisibility(segment, content, authenticity, registry, opened)
        eligibleStates(ordinal, content, scan)
        segments[ordinal] = content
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
            )
        }.asIterable()

    private fun suppressItem(item: Item): Boolean =
        try {
            Decoder(data, item.offset + 2, ::FrameError).uint() == 7uL
        } catch (_: FrameError) {
            false
        }

    private fun countVisibility(segment: WireSegment, content: SegmentContent, authenticity: SegmentAuthentication, registry: ULong, opened: OpenedSegment) {
        val folded = content.records.mapTo(HashSet()) { it.location.position }
        for (frame in segment.frames) {
            if ((opened.inner[frame.position] ?: frame).frameType == 7uL) {
                if (frame.position !in folded) {
                    unfolded += 1
                } else if (frame.position !in authenticity.authenticatedPositions) {
                    unauthenticated += 1
                }
            } else if (registry >= 2uL && frame.frameType == SEALED_FRAME && frame.position in content.opaquePositions) {
                // A sealed frame that the fold does not fold is not opened (P8 7.2).
                unopened += 1
            }
        }
    }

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
            budget.boundary()
            labellingBudget.judge = marks?.takeIf { ordinal in it.segments }?.limits
            val (report, canonical) =
                ownLabelling(state, OwnSegment(ordinal, content, rebuilt, findingsAt), if (options.holdsReferenceEncoder) data else null)
            labellingBudget.judge = null
            ownReports[ordinal] = report
            canonicalReports[ordinal] = canonical
            val difference = canonical.firstDifference
            if (difference != null) {
                findings.add(ContentFinding(ordinal, difference.position, "canonical_violated", differenceCheck(difference)))
            }
        } else if (claimsCanonical(segment)) {
            canonicalReports[ordinal] = if (wire.readFailure != null) READ_FAILED else ITEM_LIMIT
        }
    }

    private fun wholeReadFindings() {
        val decision = wire.opening.decision
        // P1: an input of zero bytes gives the finding `empty_input`, with no subject.
        if (decision == Dispatch.EMPTY_INPUT) findings.add(ContentFinding(null, null, "empty_input"))
        val limit = wire.itemLimitOffset
        if (decision == Dispatch.ITEM_COUNT) {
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

    private fun fileFold(coverage: ReadCoverage?): ContentRead {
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
        budget.boundary()
        val labelled = if (fileSizeAdmitted) labelFold(labellingBudget, fileSize, graph.foldContent(records, blobs), findings, null) else null
        labellingBudget.judge = null
        budget.boundary()
        labellingBudget.flushCanonical()
        budget.boundary()
        return ContentRead(
            wire,
            lineages,
            blobSegments,
            findings,
            graph.withRecords(blobs, records, declarations, labelled),
            states.values.filterNotNull(),
            authentication,
            Visibility(unfolded, unopened, unauthenticated),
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
