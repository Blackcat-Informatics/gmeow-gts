// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2

import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.read.CERTIFICATION_FRAME
import ca.blackcatinformatics.gts.v2.read.FormedBudget
import ca.blackcatinformatics.gts.v2.read.FormedCapacityError
import ca.blackcatinformatics.gts.v2.read.FrameError
import ca.blackcatinformatics.gts.v2.read.GraphContent
import ca.blackcatinformatics.gts.v2.read.JudgedFrame
import ca.blackcatinformatics.gts.v2.read.KEYS_FRAME
import ca.blackcatinformatics.gts.v2.read.PayloadJudge
import ca.blackcatinformatics.gts.v2.read.SOURCE_INDEX_FRAME
import ca.blackcatinformatics.gts.v2.read.SUMMARY_FRAME
import ca.blackcatinformatics.gts.v2.read.SummaryIntervals
import ca.blackcatinformatics.gts.v2.read.UnknownContentCode
import ca.blackcatinformatics.gts.v2.read.WireError
import ca.blackcatinformatics.gts.v2.read.admitSourceIndex
import ca.blackcatinformatics.gts.v2.read.checkCertificationPayload
import ca.blackcatinformatics.gts.v2.read.checkCertificationPlacement
import ca.blackcatinformatics.gts.v2.read.checkKeysRecord
import ca.blackcatinformatics.gts.v2.read.checkSummaryPayload
import ca.blackcatinformatics.gts.v2.read.decodeFrameAt
import ca.blackcatinformatics.gts.v2.read.isIndex
import ca.blackcatinformatics.gts.v2.read.lastFrameType
import ca.blackcatinformatics.gts.v2.read.text

private const val TERMS_TYPE = 1uL
private const val PLAIN_STORAGE = 1uL
private val FOLDED_TYPES = 1uL..13uL

/** The types whose content record names an interval of the frames before it. */
private val INTERVAL_TYPES = setOf(SUMMARY_FRAME, SOURCE_INDEX_FRAME)

/**
 * Settles the payloads of one inspected segment that hold an item deeper than the nesting limit, in frame order. An
 * inspection has no content phase, so this keeps the state on which a refusal depends: the count of the terms defined, the
 * intervals of the summaries and of the source indexes, and the end of the fold at a critical value of a later registry version. The opener of the segment
 * is the item from [openerOffset] to [openerEnd].
 */
internal class InspectedPayloads(private val versions: RegistryVersions, private val openerOffset: Int, private val openerEnd: Int) {
    private val graph = GraphContent(FormedBudget(ULong.MAX_VALUE), versions.newer)
    private val judge = PayloadJudge(versions, graph)
    private val known = lastFrameType(minOf(versions.registry, versions.reader))
    private val intervals = SummaryIntervals()
    private val sourceEnds = HashMap<ULong, ULong>()
    private var stopped = false

    /**
     * Whether a later refusal can depend on the decoded payload of a frame of [type]: only a newer segment holds a value that
     * stops the fold, and only an admitted summary or source index closes its interval.
     */
    fun retains(type: ULong?): Boolean = versions.newer || type in INTERVAL_TYPES

    /**
     * The final observation of the payload of [frame], the item at [offset] with the link [checked]. A typed failure that is
     * decided before the item too deep keeps the payload `verified` and is its finding (P1 section 6.3a). Otherwise a reader
     * that bounds nesting refuses the payload, and a reader that does not leaves it `verified`. No rule of its part judges a
     * frame whose envelope the reader refuses, so the fault of the envelope is the finding beside the refusal.
     */
    fun settle(frame: FrameEnvelope, offset: Int, checked: LinkObservation, observed: PayloadObservation): PayloadObservation {
        val link = checked.state
        val deep = observed.refused
        val fault = if (deep != null || frame.type in INTERVAL_TYPES) envelopeFault(frame, offset) else null
        val standing = fault == null && standing(frame, link)
        val settled =
            when {
                deep == null -> observed
                standing && fails(frame, deep) ->
                    PayloadObservation(PayloadState.VERIFIED, decoded = deep, finding = failure(frame, offset, deep))
                nestingLimitFor(versions.reader) == null -> PayloadObservation(PayloadState.VERIFIED, decoded = deep, finding = fault)
                else -> observed.copy(refused = null, finding = fault)
            }
        if (standing && frame.type == SUMMARY_FRAME) settled.decoded?.let { admitSummary(frame, it) }
        if (standing && frame.type == SOURCE_INDEX_FRAME) settled.decoded?.let { admitSource(frame, it) }
        pass(frame, link, settled)
        if (!frame.transparent && checked.effective != null) intervals.advance()
        return settled
    }

    /** The fault for which the reader refuses the envelope of the frame at [offset]: its flags, content shape, storage or signatures. */
    private fun envelopeFault(frame: FrameEnvelope, offset: Int): TypedFailure? =
        try {
            decodeFrameAt(WireBytes.of(frame.content.data), offset.toLong(), versions.registry, versions.reader)
            null
        } catch (error: FrameError) {
            TypedFailure(error.reason.text(), 0)
        }

    /** Whether the fold interprets a frame whose envelope the reader accepts. */
    private fun standing(frame: FrameEnvelope, link: FrameLink): Boolean {
        val type = frame.type ?: return false
        return frame.problem == null && link != FrameLink.BROKEN && type <= known && (!stopped || isIndex(type, versions.registry))
    }

    private fun judged(frame: FrameEnvelope) = JudgedFrame(checkNotNull(frame.type), frame.content.view(), checkNotNull(frame.payload.length))

    private fun fails(frame: FrameEnvelope, deep: CborField): Boolean =
        intervalFailure(frame) != null || judge.failsBeforeRefusal(judged(frame), deep.view(), stopped)

    /** The failure of the interval of a summary, a rule of its content record, which is decided before its payload (P5-23a). */
    private fun intervalFailure(frame: FrameEnvelope): TypedFailure? {
        if (frame.type != SUMMARY_FRAME) return null
        return try {
            intervals.check(frame.content.view())
            null
        } catch (error: WireError) {
            TypedFailure(error.reason.text(), 0)
        }
    }

    private fun failure(frame: FrameEnvelope, offset: Int, deep: CborField): TypedFailure? {
        try {
            when (frame.type) {
                KEYS_FRAME -> checkKeysRecord(frame.content.view(), frame.payload.storage?.tag == PLAIN_STORAGE, deep.view(), versions.newer)
                CERTIFICATION_FRAME -> {
                    checkCertificationPlacement(WireBytes.of(frame.content.data), openerOffset.toLong(), openerEnd.toLong(), offset.toLong())
                    checkCertificationPayload(deep.view(), openerOffset.toLong())
                }
                SOURCE_INDEX_FRAME -> admitSourceIndex(frame.content.view(), deep.view(), intervals.ordinary.toULong(), sourceEnds, versions.newer)
                else -> return intervalFailure(frame) ?: judge.beforeRefusal(judged(frame), deep.view(), stopped)
            }
        } catch (error: WireError) {
            return TypedFailure(error.reason.text(), Math.toIntExact(error.offset))
        }
        return null
    }

    /** Advances the state of the fold past a frame. */
    private fun pass(frame: FrameEnvelope, link: FrameLink, payload: PayloadObservation) {
        val type = frame.type ?: return
        if (stopped) return
        if (versions.newer && type > lastFrameType(versions.reader)) {
            stopped = frame.critical == true
            return
        }
        if (type !in FOLDED_TYPES) return
        val decoded = payload.decoded
        if (versions.newer && frame.problem == null && link != FrameLink.BROKEN && decoded != null) {
            stopped = isUnknown(frame, decoded)
        }
        if (type == TERMS_TYPE && frame.payload.contentSize.toULong() <= frameCapacity) graph.pass(frame.content.view())
    }

    /** Closes the interval of a summary that the reader admits; one with a fault leaves it open for a later summary (P5-23a). */
    private fun admitSummary(frame: FrameEnvelope, decoded: CborField) {
        try {
            val interval = intervals.check(frame.content.view())
            checkSummaryPayload(decoded.view())
            intervals.admit(interval)
        } catch (_: WireError) {
            return
        } catch (_: UnknownContentCode) {
            return
        }
    }

    /** Closes the interval of a source index that the reader admits, in its family (P5-23g). */
    private fun admitSource(frame: FrameEnvelope, decoded: CborField) {
        try {
            admitSourceIndex(frame.content.view(), decoded.view(), intervals.ordinary.toULong(), sourceEnds, versions.newer)
        } catch (_: WireError) {
            return
        } catch (_: UnknownContentCode) {
            return
        }
    }

    /** Whether the frame holds a critical value of a later registry version, at which the fold ends. */
    private fun isUnknown(frame: FrameEnvelope, decoded: CborField): Boolean =
        try {
            judge.check(judged(frame), decoded.view(), stopped)
            false
        } catch (_: UnknownContentCode) {
            true
        } catch (_: WireError) {
            false
        } catch (_: FormedCapacityError) {
            false
        }
}

private fun CborField.view(): WireBytes = WireBytes.of(data).slice(start.toLong(), end.toLong())
