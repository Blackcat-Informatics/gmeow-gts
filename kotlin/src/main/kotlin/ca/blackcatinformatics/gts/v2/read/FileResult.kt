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

// Frame types that are not content unless opaque: commit (14), index (15), parity (16).
private val NOT_CONTENT_TYPES = setOf(14uL, 15uL, 16uL)

/** Returns the P7 `payload_state` of a payload check; throws [IllegalStateException] when an unchecked payload carries no P2 reason. */
fun payloadState(check: PayloadCheck): TypedPayloadState =
    when (check.state) {
        PayloadState.VERIFIED -> VerifiedPayload
        PayloadState.DAMAGED -> DamagedPayload
        PayloadState.UNCHECKED ->
            when (check.reason) {
                PayloadReason.UNKNOWN_CODEC -> UncheckedPayload("unknown_codec")
                // The three size reasons of a payload check are the `exceeds_capacity` reason of the typed result.
                PayloadReason.STORED_SIZE, PayloadReason.DECODED_SIZE, PayloadReason.TOTAL_DECODED -> UncheckedPayload("exceeds_capacity")
                else -> error("an unchecked payload carries no P2 reason")
            }
    }

/**
 * Returns the P7 `fold_state` of a frame of a segment of a read: `opaque` with its reason for an
 * opaque frame, `not_content` for a commit, index or parity frame, else `folded` (P7 1.3).
 */
fun foldState(read: ContentRead, segment: Int, frame: WireFrame): FoldState {
    val reason = read.opaqueReasons[segment to frame.position]
    if (reason != null) return OpaqueFold(reason)
    return if (frame.frameType in NOT_CONTENT_TYPES) NotContentFrame else FoldedFrame
}
