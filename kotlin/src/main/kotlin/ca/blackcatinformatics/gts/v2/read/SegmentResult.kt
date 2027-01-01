// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes

/** Typed opener, segment and frame records of the GTS v2 read result (P7 1.1). */

enum class OpenerOutcome {
    READABLE,
    UNREADABLE,
    LINKS_UNAVAILABLE,
    ;

    val text: String get() = name.lowercase()
}

enum class IntegrityState {
    INTACT,
    INTACT_UNCHECKED,
    DAMAGED,
    NOT_CHECKED,
    ;

    val text: String get() = name.lowercase()
}

enum class PastCheck {
    ABSENT,
    NOT_CHECKED,
    MATCHES,
    DIFFERS,
    ;

    val text: String get() = name.lowercase()
}

enum class Reached {
    WALKED,
    SCANNED,
    ;

    val text: String get() = name.lowercase()
}

/** The P7 `opener` of a segment result: a header or a resync item. */
sealed interface ResultOpener

/** The `opener` variant `[1]`: a header. */
data object HeaderOpener : ResultOpener

/** The `opener` variant `[2, reached, displaced, past, marks_ignored]`. */
data class ResyncOpener(val reached: Reached, val displaced: Boolean, val past: PastCheck, val marksIgnored: Int) : ResultOpener

/** The opener fields of a P7 `segment_result`; null stands for `absent`. */
data class SegmentResult(
    val ordinal: Int,
    val offset: Long,
    val length: Long,
    val opener: ResultOpener,
    val headerIdentifier: ByteString?,
    val registryVersion: ULong?,
    val hashAlgorithm: ULong?,
    val profile: ULong?,
    val integrity: IntegrityState,
    val authenticity: Authenticity,
    val anchoredFrames: Int,
    val committedFrames: Int,
    val authenticatedFrames: Int,
    val transparentFrames: List<Int>,
    val canonical: CanonicalResult,
    val contentDigest: ByteString?,
)

/** Returns the opener outcome of a segment (P1 2.4, Header outcome). */
fun openerOutcome(segment: WireSegment): OpenerOutcome {
    if (segment.opener.value is WireError) return OpenerOutcome.UNREADABLE
    if (segment.opener.identifier == null) return OpenerOutcome.LINKS_UNAVAILABLE
    return OpenerOutcome.READABLE
}

/** The bytes hashed for past checks, kept apart from every total of the read. */
class PastCount(private val limit: ULong, val forward: Boolean = false) {
    private var total = 0L
    private val reach = HashMap<Long, Long>()
    private var exhausted = false

    /** Charges the range `[start, place)`; returns false once the limit is passed. */
    fun admit(start: Long, place: Long): Boolean {
        if (exhausted) return false
        val charge = (place - maxOf(reach[start] ?: start, start)).toLong()
        val next = total + charge
        if (next > 0 && next.toULong() > limit) {
            exhausted = true
            return false
        }
        total = next
        reach[start] = maxOf(reach[start] ?: start, place)
        return true
    }
}

private fun statedOffset(segment: WireSegment): ULong? =
    when (val value = segment.opener.value) {
        is WireError -> (value as? ResyncError)?.statedOffset
        is DecodedResync -> value.offset
        else -> null
    }

private fun pastCheck(segment: WireSegment, outcome: OpenerOutcome, data: WireBytes, count: PastCount): PastCheck {
    val value = segment.opener.value
    if (outcome == OpenerOutcome.UNREADABLE || value !is DecodedResync) return PastCheck.ABSENT
    val past = value.past ?: return PastCheck.ABSENT
    val place = segment.opener.item.offset
    if (outcome == OpenerOutcome.LINKS_UNAVAILABLE || place.toULong() < value.offset) return PastCheck.NOT_CHECKED
    // A forward read holds one running hash from the first byte, so it checks only an item at its stated offset (P7 3.7).
    if (count.forward && place.toULong() != value.offset) return PastCheck.NOT_CHECKED
    val start = (place.toULong() - value.offset).toLong()
    if (!count.admit(start, place)) return PastCheck.NOT_CHECKED
    return if (unitDigest(data.slice(start, place)).contentEquals(past.bytes)) PastCheck.MATCHES else PastCheck.DIFFERS
}

private fun resultOpener(
    segment: WireSegment,
    outcome: OpenerOutcome,
    data: WireBytes,
    count: PastCount,
    readerRegistry: ULong,
): ResultOpener {
    if (segment.opener.kind == OpenerKind.HEADER) return HeaderOpener
    val value = segment.opener.value
    val displaced: Boolean
    val marksIgnored: Int
    if (value is DecodedResync) {
        displaced = value.displaced
        marksIgnored = value.marksIgnoredBy(readerRegistry)
    } else {
        // An item unreadable before its `offset` field is displaced (P7, 1.2).
        displaced = statedOffset(segment) != segment.opener.item.offset.toULong()
        marksIgnored = 0
    }
    return ResyncOpener(
        if (segment.opener.scanned) Reached.SCANNED else Reached.WALKED,
        displaced,
        pastCheck(segment, outcome, data, count),
        marksIgnored,
    )
}

// A closing item that fails its claim is not malformed; one that breaks its grammar is.
private val CLAIM_CLOSINGS = setOf(ClosingReason.INDEX_OFFSETS, ClosingReason.INDEX_LOCATOR, ClosingReason.SNAPSHOT_LOCATOR)

// The refusals by the total rebuilt and total formed lengths (P4, P3), and by the decoded size.
private val REFUSED_TOTALS = setOf("total_rebuilt", "total_formed", "decoded_size")

// The findings of a frame whose payload state is `damaged` (P7 1.3, P8 7.2 steps 6, 7).
private val DAMAGE_FINDINGS = setOf("malformed_value", "damaged_frame", "seal_failed")

/** Returns whether an item is a damaged region or an opaque item with a defect. */
private fun damagedItem(item: Span): Boolean =
    item is DamagedRegion || (item is Item && item.kind == ItemKind.OPAQUE && item.reason != ItemReason.UNKNOWN_ITEM_KIND)

/** Returns the P7 `integrity` of a segment (P7 1.3, INTEGRITY). */
private fun integrityOf(read: ContentRead, ordinal: Int, segment: WireSegment, outcome: OpenerOutcome): IntegrityState {
    if (outcome == OpenerOutcome.LINKS_UNAVAILABLE) return IntegrityState.NOT_CHECKED
    if (outcome == OpenerOutcome.UNREADABLE) return IntegrityState.DAMAGED
    val ordinary = segment.frames.filter { !it.transparent }
    val transparent = segment.frames.filter { it.transparent }.mapTo(HashSet()) { it.position }
    // The payload state of a sealed frame is the one its opening gives (P8 7.2), which stands over the container's.
    fun payloadOf(frame: WireFrame) = (read.sealedPayloads[ordinal to frame.position] ?: frame.payload).state
    val damaged =
        segment.items.any(::damagedItem) ||
            segment.closing.any { it.reason !in CLAIM_CLOSINGS } ||
            ordinary.any { it.envelope is FrameError && it.frameType != PARITY } ||
            ordinary.any { it.link.state != LinkState.LINKED && it.link.state != LinkState.HEALED || payloadOf(it) == PayloadState.DAMAGED } ||
            read.findings.any {
                it.segment == ordinal && it.code in DAMAGE_FINDINGS && (it.position == null || it.position !in transparent)
            }
    if (damaged) return IntegrityState.DAMAGED
    if (ordinary.any { payloadOf(it) == PayloadState.UNCHECKED } ||
        read.blobSegments[ordinal]?.rebuilds.orEmpty().any { it.second is UncheckedRebuild } ||
        read.findings.any {
            it.segment == ordinal && it.code == "exceeds_capacity" && it.reason in REFUSED_TOTALS && (it.position == null || it.position !in transparent)
        }
    ) {
        return IntegrityState.INTACT_UNCHECKED
    }
    return IntegrityState.INTACT
}

/** Counts the ordinary frames before the first detached or unlinked one. */
private fun anchoredFrames(segment: WireSegment): Int {
    var count = 0
    for (frame in segment.frames) {
        if (frame.transparent || frame.link.effectiveIdentifier == null) continue // a frame with no effective identifier is no ordinary frame for any count (P1 3.4)
        if (frame.detached || (frame.link.state != LinkState.LINKED && frame.link.state != LinkState.HEALED)) break
        count += 1
    }
    return count
}

/** Returns the opener fields of each segment of a read of `data`, in file order. */
fun segmentResults(read: ContentRead, data: WireBytes, capacity: ContentCapacity): List<SegmentResult> {
    val count = PastCount(capacity.decodedBytesPerRead, capacity.forward)
    val results = ArrayList<SegmentResult>()
    for ((ordinal, segment) in read.wire.segments.withIndex()) {
        val outcome = openerOutcome(segment)
        val header = segment.opener.header
        val readable = outcome == OpenerOutcome.READABLE
        val lastCommit = read.lastCommits[ordinal] ?: 0
        val authentication = read.authentication[ordinal]
        results.add(
            SegmentResult(
                ordinal,
                segment.opener.item.offset,
                segment.endOffset - segment.opener.item.offset,
                resultOpener(segment, outcome, data, count, read.wire.readerRegistry),
                segment.opener.identifier,
                header?.registryVersion,
                header?.hashAlgorithm,
                header?.profile,
                integrityOf(read, ordinal, segment, outcome),
                authentication.authenticity,
                if (readable) anchoredFrames(segment) else 0,
                if (readable) segment.frames.count { !it.transparent && it.link.effectiveIdentifier != null && it.position <= lastCommit } else 0,
                if (readable) authentication.authenticatedFrames else 0,
                if (readable) segment.frames.filter { it.transparent }.map { it.position } else emptyList(),
                read.canonical[ordinal],
                read.ownLabelling[ordinal]?.contentDigest,
            ),
        )
    }
    return results
}

enum class RebuildState {
    VERIFIED,
    INCOMPLETE,
    REFUSED,
    NOT_RUN,
    ;

    val text: String get() = name.lowercase()
}

/**
 * A P7 `rebuild_result`: the member of a declaration and its `rebuild_state`. `member` is null for a
 * frame's own declaration, else the member's index in the directory; `reason` is set only for `incomplete`.
 */
data class RebuildRecord(val member: Int?, val state: RebuildState, val reason: RebuildFailure? = null)

enum class StoredCheck {
    MATCHES,
    MISMATCH,
    ;

    val text: String get() = name.lowercase()
}

/** A P7 `frame_result`; null stands for `absent`. */
data class FrameResult(
    val position: Int,
    val offset: Long,
    val length: Long,
    val frameType: ULong?,
    val link: LinkState,
    val payload: TypedPayloadState,
    val stored: StoredCheck?,
    val signatures: List<SignatureResult>,
    val fold: FoldState,
    val rebuilds: List<RebuildRecord>,
)

/**
 * Returns the `rebuild_result` of one declaration that P4 charges: `not_run` where the access does not run the rebuild
 * (P7 3.7, R14).
 */
private fun rebuildRecord(member: Int?, outcome: RebuildResult): RebuildRecord =
    when (outcome) {
        is VerifiedRebuild -> RebuildRecord(member, RebuildState.VERIFIED)
        is IncompleteRebuild -> RebuildRecord(member, RebuildState.INCOMPLETE, outcome.reason)
        is RefusedRebuild -> RebuildRecord(member, RebuildState.REFUSED)
        UncheckedRebuild -> RebuildRecord(member, RebuildState.NOT_RUN)
    }

/** Returns the `frame_result` fields of each frame of a segment of a read; a segment whose opener is not readable has none. */
fun frameResults(read: ContentRead, segment: Int): List<FrameResult> {
    val wire = read.wire.segments[segment]
    if (openerOutcome(wire) != OpenerOutcome.READABLE) return emptyList()
    val signed = read.authentication[segment].signatures.toMap()
    val charged = read.blobSegments[segment]?.rebuilds.orEmpty()
    return wire.frames.map { frame ->
        val item = wire.items[frame.position]
        val stored = frame.payload.storedMatches
        FrameResult(
            frame.position,
            item.offset,
            item.end - item.offset,
            frame.frameType,
            frame.link.state,
            payloadState(read.sealedPayloads[segment to frame.position] ?: frame.payload),
            if (stored == null) null else if (stored) StoredCheck.MATCHES else StoredCheck.MISMATCH,
            signed[frame.position].orEmpty(),
            foldState(read, segment, frame),
            charged.filter { (location, _) -> location.position == frame.position }.map { (location, outcome) -> rebuildRecord(location.member, outcome) },
        )
    }
}
