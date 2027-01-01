// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.RegistryVersions
import ca.blackcatinformatics.gts.v2.TypedFailure

/**
 * Shallow typed findings of a payload that nests too deep (P1 6.3a). A frame whose decoded payload holds an item deeper than the
 * limit is refused for its depth unless its content record or its payload fails on bytes before that item. Only the content
 * phase holds what such a finding needs: the final link, the running term count and the end of the fold. The payload check
 * records the refusal, and the content phase settles it here with the decoders that judge every other frame.
 */

/**
 * The frame types whose content phase makes no depth refusal. The payload grammar of `keys` and `certification` names every
 * item, none as deep as the nesting limit, so their payload fails before any item that a refusal concerns.
 */
private val CLOSED_TYPES = setOf(KEYS_FRAME, CERTIFICATION_FRAME)

/** Whether the grammar of the snapshot payload [decoded] fails before its first item deeper than the limit. */
internal fun snapshotFails(decoded: WireBytes): Boolean {
    val refusal = checkNotNull(nestingRefusal(decoded)) { "a refused payload holds an item deeper than the limit" }
    return try {
        checkSnapshotPayload(decoded.slice(0, refusal))
        false
    } catch (error: WireError) {
        error.offset < refusal
    }
}

/** The fields of a frame that its content rules read. `decodedLength` is that of the whole payload. */
internal class JudgedFrame(val frameType: ULong, val content: WireBytes, val decodedLength: ULong)

/** Judges frames of one segment from the state that its fold has reached in [graph]. */
internal class PayloadJudge(private val versions: RegistryVersions, private val graph: GraphContent) {
    private val registry = minOf(versions.registry, versions.reader)

    /** Whether a typed failure of [frame] is decided before the first item of [decoded] deeper than the limit. */
    fun failsBeforeRefusal(frame: JudgedFrame, decoded: WireBytes, stopped: Boolean): Boolean =
        frame.frameType in CLOSED_TYPES || beforeRefusal(frame, decoded, stopped) != null

    /**
     * The typed failure of [frame] that is decided before the first item of [decoded] deeper than the limit, with its offset
     * in the payload, `0` for a failure of the content record, or null when there is none. [stopped] is whether the fold of
     * the segment has ended.
     *
     * The decoders run over the payload bytes before that item, so a decision that needs a later byte fails at its offset or
     * after it and is not made. A failure of the content record is decided before any payload byte: it repeats with an empty
     * payload, which tells it from a payload failure. A value of a later registry version is no failure (P1 2.7), so the
     * refusal stands over it.
     */
    fun beforeRefusal(frame: JudgedFrame, decoded: WireBytes, stopped: Boolean): TypedFailure? {
        val refusal = checkNotNull(nestingRefusal(decoded)) { "a settled payload holds an item deeper than the limit" }
        val first = failure(frame, decoded.slice(0, refusal), stopped) ?: return null
        val content = failure(frame, decoded.slice(0, 0), stopped)
        if (content != null && content.reason == first.reason && content.offset == first.offset) return TypedFailure(first.reason.text(), 0)
        return if (first.offset < refusal) TypedFailure(first.reason.text(), Math.toIntExact(first.offset)) else null
    }

    /** The first failure of the content record and of [payload], or null when there is none that this reader decides. */
    private fun failure(frame: JudgedFrame, payload: WireBytes, stopped: Boolean): WireError? =
        try {
            check(frame, payload, stopped)
            null
        } catch (error: WireError) {
            error
        } catch (error: UnknownContentCode) {
            // A code that the segment's own version does not hold is unregistered (P1 2.7).
            if (versions.newer) null else ContentError(WireReason.UNREGISTERED_VALUE, error.offset)
        } catch (_: FormedCapacityError) {
            null
        }

    /** Judges the content record and [payload], the first bytes of `decodedLength` bytes. Throws what the decoders throw. */
    fun check(frame: JudgedFrame, payload: WireBytes, stopped: Boolean) {
        val kind = frame.frameType
        val content = frame.content
        when {
            isIndex(kind, registry) -> checkIndexPayload(payload, versions, stopped, kind == STRUCTURAL_INDEX)
            kind in 1uL..5uL -> graph.check(kind.toInt(), content, payload)
            kind == 6uL -> decodeBindings(content, payload, versions.newer)
            kind == 7uL -> decodeSuppression(content, payload, versions.newer)
            kind == SNAPSHOT_FRAME -> checkSnapshotPayload(payload)
            kind == SUMMARY_FRAME -> checkSummaryPayload(payload, frame.decodedLength)
            kind == EXECUTABLE_FRAME -> checkOperationFrame(kind, content, payload, versions.newer, frame.decodedLength)
            // The caller judges the interval against the frames before the index, as it does that of a summary.
            kind == SOURCE_INDEX_FRAME -> admitSourceIndex(content, payload, ULong.MAX_VALUE, HashMap(), versions.newer)
            kind == STRING_INDEX_FRAME -> {
                checkStringIndexContent(content)
                checkStringIndexPayload(payload)
            }
            else -> decodeBlobContent(kind, content, frame.decodedLength, payload, versions.newer)
        }
    }
}
