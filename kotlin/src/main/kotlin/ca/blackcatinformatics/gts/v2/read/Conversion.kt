// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/** The error-severity codes of P2 that result admission emits. */
val ERROR_FINDINGS: Set<String> =
    setOf(
        "unsupported_registry_version",
        "unsupported_critical",
        "malformed_value",
        "damaged_frame",
        "commit_count_mismatch",
        "commit_root_mismatch",
        "declared_order_violated",
        "forward_reference",
        "position_constraint",
        "ill_formed_term",
        "canonical_violated",
        "parity_mismatch",
        "repair_failed",
        "conflicting_declaration",
    )

// Error-severity codes of the P2 finding table that result admission does not emit. The proof
// codes belong to range and consistency proofs; the P9 proof is checked by comparing the content
// digest of the result read with the expected digest.
val UNCHECKED_ERROR_CODES: Set<String> =
    setOf("chain_break", "proof_malformed", "proof_failed", "signature_invalid", "profile_violation")

private val CAPACITY_REASONS = setOf(PayloadReason.STORED_SIZE, PayloadReason.DECODED_SIZE, PayloadReason.TOTAL_DECODED, PayloadReason.NESTING_DEPTH)

/** The conversion refused by the work budget: the refusal that the debit order gives. */
data class ConversionRefused(val refusal: BudgetRefusal) : ConversionResult

/** The caller's signal was observed at an observation point. */
data object ConversionCancelled : ConversionResult {
    fun encode(): ByteArray = CANCELLED_ENCODING
}

private fun rebuilds(read: ContentRead, ordinal: Int): List<Pair<BlobLocation, RebuildResult>> =
    read.blobSegments[ordinal]?.rebuilds ?: emptyList()

private fun capacityRefused(read: ContentRead): Boolean =
    read.wire.itemLimitOffset != null ||
        read.wire.segments.any { segment ->
            segment.frames.any { it.payload.state == PayloadState.UNCHECKED && it.payload.reason in CAPACITY_REASONS }
        } ||
        read.findings.any { it.code == "labelling_refused" || (it.code == "exceeds_capacity" && it.reason == "total_formed") } ||
        read.wire.segments.indices.any { ordinal -> rebuilds(read, ordinal).any { (_, outcome) -> outcome is RefusedRebuild } }

private fun intact(read: ContentRead, segment: WireSegment, ordinal: Int): Boolean {
    val opener = segment.opener.value
    return opener !is WireError &&
        segment.opener.identifier != null &&
        segment.items.none { it is DamagedRegion || (it as Item).reason != null } &&
        segment.frames.all {
            it.transparent || (it.envelope !is WireError && it.link.state != LinkState.BROKEN && it.payload.state == PayloadState.VERIFIED)
        } &&
        read.findings.all {
            it.segment != ordinal || (it.code != "malformed_value" && it.code != "damaged_frame" && it.reason != "total_formed")
        } &&
        rebuilds(read, ordinal).all { (_, outcome) -> outcome !is RefusedRebuild && outcome !is UncheckedRebuild } &&
        segment.closing.all {
            it.reason == ClosingReason.INDEX_OFFSETS || it.reason == ClosingReason.INDEX_LOCATOR || it.reason == ClosingReason.SNAPSHOT_LOCATOR
        }
}

private fun contentCapacity(capacity: ConversionCapacity): ContentCapacity =
    ContentCapacity(
        storedBytesPerFrame = capacity.storedBytesPerFrame,
        decodedBytesPerFrame = capacity.decodedBytesPerFrame,
        decodedBytesPerRead = capacity.decodedBytesPerRead,
        itemsPerRead = capacity.itemsPerRead,
        rebuiltBytesPerRead = capacity.rebuiltBytesPerRead,
        formedBytesPerRead = capacity.formedBytesPerRead,
        labelledLines = capacity.labelledLines,
        labelledBytesPerRead = capacity.labelledBytesPerRead,
        labellingUnits = capacity.labellingUnits,
        cryptographicUnits = capacity.cryptographicUnits,
    )

/** Projects the independent reader's observations for P9 result admission. */
internal fun readResult(data: ByteArray, capacity: ConversionCapacity, budget: WorkBudget): ResultRead {
    budget.boundary()
    val inputs = ReadInputs()
    val verifier = SignatureVerifier(inputs.heldKeys, inputs.trustedKeys, budget)
    val read = readContent(WireBytes.of(data), contentCapacity(capacity), inputs, ReadSetup(budget, verifier, ValidatedSealing()))
    budget.boundary()
    val refused = capacityRefused(read)
    if (refused || read.wire.opening.decision == Dispatch.FIRST_GENERATION) {
        return ResultRead(null, null, visibleComplete = false, capacityRefused = refused, errorOrFatal = false)
    }
    val error =
        read.wire.opening.damagedPrefix != null ||
            read.wire.segments.any { it.framingFailure?.failure == FramingReason.UNDELIMITABLE_INPUT } ||
            read.findings.any { it.code in ERROR_FINDINGS } ||
            read.authentication.any { segment ->
                segment.signatures.any { (_, signatures) -> signatures.any { it.outcome.status == SignatureStatus.INVALID } }
            }
    require(read.wire.segments.size == read.canonical.size && read.canonical.size == read.ownLabelling.size) {
        "zip() argument lengths differ"
    }
    val segments =
        read.wire.segments.mapIndexed { ordinal, segment ->
            val canonical = read.canonical[ordinal]
            ResultSegment(
                canonicalClaimed = canonical.claimed,
                structureVerified = canonical.structure.state == CheckStatus.VERIFIED,
                labellingVerified = canonical.labelling.state == CheckStatus.VERIFIED,
                intact = intact(read, segment, ordinal),
                contentDigest = read.ownLabelling[ordinal]?.contentDigest?.bytes,
            )
        }
    return ResultRead(
        segments = segments,
        contentDigest = read.fold?.contentDigest?.bytes,
        visibleComplete = read.visibility?.complete == true,
        capacityRefused = false,
        errorOrFatal = error,
    )
}

/**
 * Reads the source twice and returns verified canonical v2 bytes and a proof.
 *
 * Every L1 run debits the labelling credit of `capacity` (P9 6): the runs outside compaction at
 * tag 7 and the run of compaction at tag 8. A debit that the credit cannot cover returns
 * [ConversionRefused]; a signal of `cancelled` observed at an observation point returns
 * [ConversionCancelled]. Neither is a conversion result or a [ConversionStop].
 */
fun convert(
    read: () -> ByteArray,
    capacity: ConversionCapacity = ConversionCapacity(),
    cancelled: (() -> Boolean)? = null,
): ConversionResult {
    val budget = conversionBudget(capacity, cancelled)
    return try {
        convertWith(read, capacity, budget).also { budget.boundary() }
    } catch (exhausted: BudgetExhausted) {
        ConversionRefused(exhausted.refusal)
    } catch (_: ReadCancelled) {
        ConversionCancelled
    }
}
