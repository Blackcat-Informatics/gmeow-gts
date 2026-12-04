// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Result of judging a segment's P7 canonical claim. */

/** The first difference of a canonical check: a [StructureDifference] or a [LabellingDifference]. */
sealed interface Difference {
    val position: Int
}

enum class UncheckedReason {
    NOT_CLAIMED,
    EXCEEDS_CAPACITY,
    LABELLING_REFUSED,
    ENCODER_NOT_HELD,
    READ_FAILED,
    ACCESS,
    ;

    val text: String get() = name.lowercase()
}

enum class CheckStatus {
    VERIFIED,
    FAILED,
    UNCHECKED,
    ;

    val text: String get() = name.lowercase()
}

data class CheckState(val state: CheckStatus, val reason: UncheckedReason? = null)

data class CanonicalResult(
    val claimed: Boolean,
    val structure: CheckState,
    val labelling: CheckState,
    val storage: CheckState,
    val firstDifference: Difference?,
)

private val NO_CLAIM = CheckState(CheckStatus.UNCHECKED, UncheckedReason.NOT_CLAIMED)
val NOT_CLAIMED = CanonicalResult(false, NO_CLAIM, NO_CLAIM, NO_CLAIM, null)
private val CAPACITY = CheckState(CheckStatus.UNCHECKED, UncheckedReason.EXCEEDS_CAPACITY)
private val ACCESS = CheckState(CheckStatus.UNCHECKED, UncheckedReason.ACCESS)
/** The levels of a claimed segment that a read with the access `forward` does not check (P7 3.7, R22). */
val ACCESS_NOT_CHECKED = CanonicalResult(true, ACCESS, ACCESS, ACCESS, null)
val ITEM_LIMIT = CanonicalResult(true, CAPACITY, CAPACITY, CAPACITY, null)
private val FAILED_READ = CheckState(CheckStatus.UNCHECKED, UncheckedReason.READ_FAILED)

/** The levels of a claimed segment of a read that failed: unchecked, never a difference (P7 4.6, A FAILED READ). */
val READ_FAILED = CanonicalResult(true, FAILED_READ, FAILED_READ, FAILED_READ, null)

/** The state of a level: unchecked for a reason, else verified or failed by its difference. */
fun checked(difference: Difference?, reason: UncheckedReason? = null): CheckState {
    if (reason != null) return CheckState(CheckStatus.UNCHECKED, reason)
    return CheckState(if (difference == null) CheckStatus.VERIFIED else CheckStatus.FAILED)
}
