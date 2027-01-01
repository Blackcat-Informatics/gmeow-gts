// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import java.util.Arrays

/*
 * The layout, claims and runs of the sealed member index (P8 8.3).
 *
 * A sealed member index is a sealed frame of inner type `sealed_members`. Its layout is judged by P8-62 from the
 * segment's frames in order, and its claims and the runs of its packs by P8-44 and P8-45 once the packs of the
 * segment are folded: a pack counts its members only when its inner frame passes the fold. This module judges those
 * rules from per-frame views and holds no reader state of its own.
 */

/** `Nr`, the count constant of the entry frames (P7, "The constants"). */
const val RUN_MEMBERS: Int = 1 shl 20

/** An entry of a member index: the unit digest, the pack ordinal and the member index. */
data class MemberEntry(val digest: ByteString, val packOrdinal: ULong, val memberIndex: ULong)

/** An opened sealed member index whose content and payload pass P8-43 (8.3). */
data class MemberIndex(val position: Int, val ordinal: Int, val keyIndex: Int, val first: ULong, val entries: List<MemberEntry>)

/**
 * What the judgement of P8-62 to P8-45 needs of one frame of a segment. `ordinal` is null for a frame without an
 * effective identifier. A sealed frame is `resolved` when it was opened to an inner frame. `packUnits` is set for a
 * resolved pack whose members are counted (P8-62): it maps the member index of each chunk and blob member to its
 * unit digest. `memberIndex` is a resolved member index that passed P8-43; `isMemberIndex` marks every resolved
 * member index, whatever its outcome of P8-43.
 */
data class FrameView(
    val position: Int,
    val ordinal: Int?,
    val transparent: Boolean,
    val sealed: Boolean,
    val keyIndex: Int? = null,
    val resolved: Boolean = false,
    val isPack: Boolean = false,
    val packUnits: Map<Int, ByteString>? = null,
    val isMemberIndex: Boolean = false,
    val memberIndex: MemberIndex? = null,
)

/**
 * The outcome of the member indexes of one segment. `broken` maps the position of each member index that P8-62
 * refuses to its `malformed_value` reason. `claims` lists the position of each `index_claim_failed` with the reason
 * `sealed_members` (P8-44, P8-45), in the order they are found.
 */
data class MemberJudgement(val broken: MutableMap<Int, String> = LinkedHashMap(), val claims: MutableList<Int> = ArrayList())

/** The run state of one key index: A, U, S, its packs and its admitted indexes. */
private class MemberKeyState {
    var admittedOrdinal = 0 // A
    var unresolvedOrdinal: Int? = null // U
    var uncountedAfter = false // S
    val packs = ArrayList<FrameView>()
    val indexes = ArrayList<MemberIndex>()
    var hasUnresolved = false
}

/**
 * Judges the member indexes of a segment whose frames are given in segment order. The layout of each member index
 * is judged first (P8-62), then, for each key index whose sealed frames all resolved, its claims (P8-44) and its
 * runs (P8-45).
 */
fun judgeMemberIndexes(frames: List<FrameView>): MemberJudgement {
    val judgement = MemberJudgement()
    val keys = LinkedHashMap<Int, MemberKeyState>()
    var unattributed: Int? = null // L
    var neighbour: FrameView? = null
    for (frame in frames) {
        if (frame.transparent) continue
        val ordinal = frame.ordinal
        if (!frame.sealed || ordinal == null) {
            neighbour = frame
            continue
        }
        val keyIndex = frame.keyIndex
        if (keyIndex == null) {
            unattributed = ordinal
            neighbour = frame
            continue
        }
        val state = keys.getOrPut(keyIndex) { MemberKeyState() }
        if (!frame.resolved) {
            state.unresolvedOrdinal = ordinal
            state.hasUnresolved = true
        } else if (frame.isPack) {
            state.packs.add(frame)
            if (frame.packUnits == null && ordinal > state.admittedOrdinal) state.uncountedAfter = true
        } else if (frame.memberIndex != null) {
            // A member index that fails P8-43 has no layout to judge and no state.
            judgeLayout(frame, neighbour, unattributed, state, judgement)
        }
        neighbour = frame
    }
    for ((keyIndex, state) in keys) {
        if (state.hasUnresolved) continue
        judgeRuns(keyIndex, frames, state, judgement)
        judgeClaims(state, judgement)
    }
    return judgement
}

/** Applies P8-62 to a member index, updating the key's state when it is admitted. */
private fun judgeLayout(frame: FrameView, neighbour: FrameView?, unattributed: Int?, state: MemberKeyState, judgement: MemberJudgement) {
    val member = frame.memberIndex!!
    val ordinal = frame.ordinal!!
    val first = member.first
    val admitted = state.admittedOrdinal
    // C (P8-62): the later of U and of L, where L counts only above A; none when neither is present.
    val candidate = listOfNotNull(state.unresolvedOrdinal, unattributed?.takeIf { it > admitted }).maxOrNull()
    val threshold = candidate ?: admitted
    val counted = state.packs.filter { it.packUnits != null && it.ordinal != null && it.ordinal > threshold }
    val n = minOf(counted.size, 2)
    val s = minOf(counted.sumOf { (it.packUnits ?: emptyMap()).size.toLong() }, RUN_MEMBERS + 1L)
    val neighbourOk =
        when {
            neighbour?.ordinal == null -> false // P8-62: a frame without an effective identifier breaks the layout
            neighbour.sealed && neighbour.keyIndex == null -> true // an unattributed sealed frame
            neighbour.sealed && neighbour.keyIndex == member.keyIndex -> neighbour.isPack || !neighbour.resolved
            else -> false
        }
    val breaks =
        (first > 0uL && neighbour != null && neighbour.ordinal != null && neighbour.ordinal.toULong() == first) ||
            (candidate == null && first != admitted.toULong()) ||
            (candidate != null && (first < admitted.toULong() || first > candidate.toULong())) ||
            !neighbourOk ||
            (n >= 2 && s >= RUN_MEMBERS + 1L) ||
            (candidate == null && !state.uncountedAfter && n == 0)
    if (breaks) {
        judgement.broken[frame.position] = "unordered_or_repeated"
        return
    }
    state.admittedOrdinal = ordinal
    state.unresolvedOrdinal = null
    state.uncountedAfter = false
    state.indexes.add(member)
}

/**
 * Forms the runs of P8-45 and reports each run whose last pack has no index after it. Only the packs whose members
 * are counted form runs: a pack whose inner frame fails the fold has no members to weigh or to claim.
 */
private fun judgeRuns(keyIndex: Int, frames: List<FrameView>, state: MemberKeyState, judgement: MemberJudgement) {
    val packs = state.packs.filter { it.packUnits != null }
    val runs = ArrayList<FrameView>()
    var start = 0
    while (start < packs.size) {
        var total = 0L
        var end = start
        while (end < packs.size) {
            val weight = (packs[end].packUnits ?: emptyMap()).size.toLong()
            if (end > start && total + weight > RUN_MEMBERS) break
            total += weight
            end += 1
        }
        runs.add(packs[end - 1])
        start = end
    }
    if (runs.isEmpty()) return
    val ordered = frames.filter { !it.transparent }
    val following = HashMap<Int, FrameView?>()
    for ((at, frame) in ordered.withIndex()) following[frame.position] = if (at + 1 < ordered.size) ordered[at + 1] else null
    for (last in runs) {
        val after = following[last.position]
        if (after == null || !(after.isMemberIndex && after.keyIndex == keyIndex)) judgement.claims.add(last.position)
    }
}

private fun memberOf(pack: FrameView, memberIndex: ULong): ByteString? =
    if (memberIndex <= Int.MAX_VALUE.toULong()) pack.packUnits?.get(memberIndex.toInt()) else null

/** Compares the admitted chain of member indexes with its packs (P8-44). */
private fun judgeClaims(state: MemberKeyState, judgement: MemberJudgement) {
    if (state.indexes.isEmpty()) return
    val byOrdinal = HashMap<Int, MemberIndex>()
    for (index in state.indexes) byOrdinal[index.ordinal] = index
    var current = state.indexes.maxBy { it.ordinal }
    while (true) {
        val low = current.first
        val high = (current.ordinal - 1).toLong()
        val covered =
            state.packs.filter {
                it.packUnits != null && it.ordinal != null && low <= it.ordinal.toULong() && high >= 0 && it.ordinal.toLong() <= high
            }
        val listed = HashSet<Pair<ULong, ULong>>()
        for (entry in current.entries) {
            listed.add(Pair(entry.packOrdinal, entry.memberIndex))
            val bearsOut = covered.any { it.ordinal!!.toULong() == entry.packOrdinal && memberOf(it, entry.memberIndex) == entry.digest }
            if (!bearsOut) judgement.claims.add(current.position)
        }
        for (pack in covered) {
            for (memberIndex in pack.packUnits!!.keys) {
                if (Pair(pack.ordinal!!.toULong(), memberIndex.toULong()) !in listed) judgement.claims.add(current.position)
            }
        }
        if (current.first == 0uL) return
        val previous = if (current.first <= Int.MAX_VALUE.toULong()) byOrdinal[current.first.toInt()] else null
        if (previous == null) {
            judgement.claims.add(current.position)
            return
        }
        current = previous
    }
}

/** Orders two member entries as the Python tuples `(digest, pack_ordinal, member_index)` compare. */
fun compareMemberEntries(left: MemberEntry, right: MemberEntry): Int {
    val byDigest = Arrays.compareUnsigned(left.digest.bytes, right.digest.bytes)
    if (byDigest != 0) return byDigest
    val byPack = left.packOrdinal.compareTo(right.packOrdinal)
    return if (byPack != 0) byPack else left.memberIndex.compareTo(right.memberIndex)
}
