// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Typed payload and fold states of a frame (P7 1.3, P2 enumerations). */

/**
 * The typed `payload_state` of a frame: `verified`, `damaged` or `unchecked` with its P2 reason.
 * The name [PayloadState] is the payload check's own state.
 */
sealed interface TypedPayloadState

data object VerifiedPayload : TypedPayloadState

data object DamagedPayload : TypedPayloadState

/** The `payload_state` variant `unchecked`, carrying its P2 reason (`unknown_codec` or `exceeds_capacity`). */
data class UncheckedPayload(val reason: String) : TypedPayloadState

/** The typed `fold_state` of a frame. */
sealed interface FoldState

data object FoldedFrame : FoldState

data object NotContentFrame : FoldState

/** The `fold_state` variant `opaque`, carrying its P2 reason. */
data class OpaqueFold(val reason: OpaqueReason) : FoldState

private val NOT_CONTENT_TYPES = setOf(COMMIT, PARITY, SNAPSHOT_FRAME, CERTIFICATION_FRAME, SUMMARY_FRAME, STATE_PAGE_FRAME, EXECUTABLE_FRAME, STRING_INDEX_FRAME, SOURCE_INDEX_FRAME)

/** Returns the P7 `payload_state` of a payload check; requires a P2 reason for an unchecked payload. */
fun payloadState(check: PayloadCheck): TypedPayloadState =
    when (check.state) {
        PayloadState.VERIFIED -> VerifiedPayload
        PayloadState.DAMAGED -> DamagedPayload
        PayloadState.UNCHECKED -> {
            val reason = if (check.reason == PayloadReason.UNKNOWN_CODEC) {
                "unknown_codec"
            } else {
                require(check.reason in capacityReasons) { "an unchecked payload requires a codec or capacity reason, got ${check.reason}" }
                "exceeds_capacity"
            }
            UncheckedPayload(reason)
        }
    }

private val capacityReasons = setOf(PayloadReason.STORED_SIZE, PayloadReason.DECODED_SIZE, PayloadReason.TOTAL_DECODED, PayloadReason.NESTING_DEPTH)

/**
 * Returns the P7 `fold_state` of a frame of a segment of a read: `opaque` with its reason for an
 * opaque frame, `not_content` for a commit, index, parity, snapshot, certification, summary, state page, executable or string index frame, else `folded` (P7 1.3).
 */
fun foldState(read: ContentRead, segment: Int, frame: WireFrame): FoldState {
    val reason = read.opaqueReasons[segment to frame.position]
    if (reason != null) return OpaqueFold(reason)
    return if (frame.index || frame.frameType in NOT_CONTENT_TYPES) NotContentFrame else FoldedFrame
}
