// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.math.BigInteger
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class LabellingAdmissionTest {
    @Test
    fun wideDebitsKeepTheExactUnsignedBoundaryAndObserveCancellation() {
        val maximum = ULong.MAX_VALUE.toBig()
        val own = WorkBudget(ULong.MAX_VALUE, 0uL, record = true)
        val meter = own.labelling(OWN_FOLD_LABELLING)
        meter.debit("canonical_line_sequence", maximum)
        assertEquals(ULong.MAX_VALUE, own.spent(LABELLING))
        val replay = WorkBudget(ULong.MAX_VALUE, 0uL).labelling(CANONICAL_CHECK)
        replay.replay(meter.entries)
        assertEquals(meter.entries, replay.entries)

        val converted = WorkBudget(ULong.MAX_VALUE, 0uL, relabel = mapOf(OWN_FOLD_LABELLING to CONVERTER_LABELLING))
        val refused = assertFailsWith<BudgetExhausted> {
            converted.labelling(OWN_FOLD_LABELLING).debit("canonical_line_sequence", maximum + BigInteger.ONE)
        }
        assertEquals(BudgetRefusal(LABELLING, CONVERTER_LABELLING), refused.refusal)
        assertEquals(0uL, converted.spent(LABELLING))
        val cancelled = WorkBudget(0uL, 0uL, cancelled = { true })
        assertFailsWith<ReadCancelled> { cancelled.labelling(OWN_FOLD_LABELLING).debit("canonical_line_sequence", maximum + BigInteger.ONE) }
    }

    @Test
    fun sharedTermsHaveSeparateRankSplitAndStartBoundaries() {
        val terms = LabellingTerms()
        val p = terms.add(LabellingIri("p".encodeToByteArray()))
        val a = terms.add(LabellingBlank("a".encodeToByteArray()))
        val b = terms.add(LabellingBlank("b".encodeToByteArray()))
        val shared = terms.add(Triple(a, p, b))
        val input = LabellingInput(terms, listOf(QuadRow(shared, p, shared)))
        val prefix = listOf("source_id_rank" to BigInteger.valueOf(4), "split_input" to BigInteger.valueOf(3))
        for ((count, credit) in listOf(0uL, 4uL, 7uL).withIndex()) {
            val meter = WorkBudget(credit, 0uL).labelling(OWN_FOLD_LABELLING)
            val stop = assertFailsWith<BudgetExhausted> { labelBudgeted(input, meter) }
            assertEquals(BudgetRefusal(LABELLING, OWN_FOLD_LABELLING), stop.refusal)
            assertEquals(prefix.take(count), meter.entries)
        }
        val empty = LabellingInput(LabellingTerms(), emptyList())
        val meter = WorkBudget(0uL, 0uL, cancelled = { error("empty labelling observed a signal") }).labelling(OWN_FOLD_LABELLING)
        assertContentEquals(java.util.HexFormat.of().parseHex("bf4b40a613c1cc97ababeccefc1c1c810dde52818d8928603f2180376f06fb5e"), labelBudgeted(empty, meter).sequence.digest)
        assertTrue(meter.entries.isEmpty())
    }

    @Test
    fun equalChildrenDebitEachExchangeAndRetainZeroObservationsAcrossPasses() {
        val terms = LabellingTerms()
        val p = terms.add(LabellingIri("p".encodeToByteArray()))
        val hub = terms.add(LabellingBlank("h".encodeToByteArray()))
        val lines = listOf("a", "b", "c").map { QuadRow(hub, p, terms.add(LabellingBlank(it.encodeToByteArray()))) }
        val own = WorkBudget(ULong.MAX_VALUE, 0uL).labelling(OWN_FOLD_LABELLING)
        labelBudgeted(LabellingInput(terms, lines), own)
        assertEquals(List(4) { BigInteger.valueOf(9) }, own.entries.filter { it.first == "map_check" }.map { it.second })
        val refinement = own.entries.subList(
            own.entries.indexOfFirst { it.first == "start" } + 1,
            own.entries.indexOfFirst { it.first == "fix_sum" },
        )
        assertTrue(refinement.any { it.second == BigInteger.ZERO })
        assertEquals(2, own.entries.windowed(refinement.size).count { it == refinement })
        val stop = own.entries.indexOfFirst { it.second == BigInteger.ZERO }
        var observed = 0
        val budget = WorkBudget(ULong.MAX_VALUE, 0uL, cancelled = { observed++ == stop }, record = true)
        val replay = budget.labelling(CANONICAL_CHECK)
        assertFailsWith<ReadCancelled> { replay.replay(own.entries) }
        assertEquals(own.entries.take(stop), replay.entries)
        assertEquals(replay.entries.sumOf { it.second.toLong().toULong() }, budget.spent(LABELLING))
    }
}
