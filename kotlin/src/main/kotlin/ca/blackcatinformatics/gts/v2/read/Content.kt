// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString

/** Whole-input graph and blob content reading for GTS v2. */

/**
 * The caller's inputs of a read beside the bytes and the capacity. `trustedKeys` and `heldKeys` are the typed
 * verifier inputs of P6 3.3, as the caller offers them; the read canonicalizes them under the schedule of tag 9
 * before it reads a byte of the input (P7 2.2). `firstAndSecond` is passed to the wire read: a first-generation
 * input is then a `first_generation` decision for the legacy reader, and with false it is refused as
 * `unsupported_generation`. `holdsReferenceEncoder` selects the storage level of a claimed segment: with false it
 * is `unchecked` with `encoder_not_held`, with true the stored bytes are compared with the canonical bytes.
 * `budget` holds the two credits of the read and defaults to the credits of the capacity. `sealingInput` is the
 * reader's own key input for sealed frames (P8 4.4). `readerRegistry` is the registry version the reader implements
 * (P1 2.7): the content is interpreted at that version whatever a segment header declares; a header above it is case
 * (b), its values above the reader's version are judged as unknown values (P1 3.3) and no sealed frame is opened.
 * `readFailure` is the failed read that follows the bytes of `data` (P1 6.4): its `offset` is the length of `data`.
 * `marks` is the input `marks` of the read (P7 2.1): null honours no mark.
 */
data class ReadContentOptions(
    val trustedKeys: Iterable<ByteArray> = emptyList(),
    val heldKeys: Iterable<HeldKey> = emptyList(),
    val firstAndSecond: Boolean = true,
    val holdsReferenceEncoder: Boolean = false,
    val budget: WorkBudget? = null,
    val sealingInput: SealingInput? = null,
    val readerRegistry: ULong = DEFAULT_READER_REGISTRY,
    val readFailure: ReadFailure? = null,
    val marks: MarkLimits? = null,
)

/**
 * Reads wire bytes and folds the supported graph and blob content. Throws [BudgetExhausted] or [ReadCancelled]
 * at a stop. The caller returns the corresponding typed outcome.
 *
 * The signal is observed before every debit and at every stage boundary: before tag 9, between tag 9 and the first
 * file byte, before the authentication and the own-fold labelling of each segment, before the labelling of the file
 * fold, before the canonical checks and before the result is returned. A sealing input is validated under the
 * tag-9 schedule before the file is read. Throws [IllegalArgumentException] when `holdsReferenceEncoder` is true and
 * this runtime does not run the reference encoder of P7 4.4.
 */
internal fun readContent(
    data: ByteArray,
    capacity: ContentCapacity = ContentCapacity(),
    options: ReadContentOptions = ReadContentOptions(),
): ContentRead {
    require(!options.holdsReferenceEncoder || referenceEncoderAvailable()) {
        "holdsReferenceEncoder requires the reference encoder of P7 4.4: libzstd 1.5.7 on x86-64"
    }
    val budget = options.budget ?: WorkBudget(capacity.labellingUnits, capacity.cryptographicUnits)
    budget.boundary()
    val verifier = SignatureVerifier(options.heldKeys, options.trustedKeys, budget)
    require(options.readerRegistry in 1uL..2uL) { "registry_version ${options.readerRegistry} is not implemented" }
    require(options.readerRegistry >= 2uL || options.sealingInput == null) { "registry version 1 has no sealing input" }
    val sealing = options.sealingInput?.let { validateSealingInput(it, budget) } ?: ValidatedSealing()
    budget.boundary()
    val wire =
        readWire(
            data,
            WireLimits(capacity.itemsPerRead, capacity.storedBytesPerFrame, capacity.decodedBytesPerFrame, capacity.decodedBytesPerRead, capacity.forward, options.marks),
            options.firstAndSecond,
            options.readerRegistry,
            options.readFailure,
        )
    return ContentReader(data, capacity, options, ReadSetup(budget, verifier, sealing, wire)).run()
}

/** The state of a read once the key inputs are validated and the wire is read. */
class ReadSetup(val budget: WorkBudget, val verifier: SignatureVerifier, val sealing: ValidatedSealing, val wire: WireRead)

private fun differenceCheck(difference: Difference): String =
    when (difference) {
        is StructureDifference -> difference.check.text
        is LabellingDifference -> difference.check.text
    }

private class ContentReader(
    private val data: ByteArray,
    private val capacity: ContentCapacity,
    private val options: ReadContentOptions,
    setup: ReadSetup,
) {
    private val budget = setup.budget
    private val verifier = setup.verifier
    private val wire = setup.wire
    private val sealedRead = SealedRead(budget, setup.sealing, HashMap(), wire.payloadBudget, capacity.decodedBytesPerFrame, options.readerRegistry)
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
        val content = readSegmentContent(SegmentScan(data, segment, ordinal, capacity, findings, options.readerRegistry), formed, scan.lastCommit, opened)
        formed.scope = null
        findings.addAll(judgeSegmentMemberIndexes(ordinal, segment, opened, content).filterNot { capacity.forward && it.code == "index_claim_failed" })
        for ((position, reason) in content.opaqueReasons) opaqueReasons[ordinal to position] = reason
        val registry = minOf(header.registryVersion, options.readerRegistry)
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
                readSignatures(data, segment, frame, capacity.storedBytesPerFrame, options.readerRegistry),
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
