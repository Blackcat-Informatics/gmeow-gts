// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class LabellingAdmissionTest {
    @Test
    fun sharedTermsHaveSeparateRankSplitAndStartBoundaries() {
        val terms = LabellingTerms()
        val p = terms.add(LabellingIri("p".encodeToByteArray()))
        val a = terms.add(LabellingBlank("a".encodeToByteArray()))
        val b = terms.add(LabellingBlank("b".encodeToByteArray()))
        val shared = terms.add(Triple(a, p, b))
        val input = LabellingInput(terms, listOf(QuadRow(shared, p, shared)))
        val prefix = listOf("source_id_rank" to 4L, "split_input" to 3L)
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
        assertEquals(List(4) { 9L }, own.entries.filter { it.first == "map_check" }.map { it.second })
        val refinement = own.entries.subList(
            own.entries.indexOfFirst { it.first == "start" } + 1,
            own.entries.indexOfFirst { it.first == "fix_sum" },
        )
        assertTrue(refinement.any { it.second == 0L })
        assertEquals(2, own.entries.windowed(refinement.size).count { it == refinement })
        val stop = own.entries.indexOfFirst { it.second == 0L }
        var observed = 0
        val budget = WorkBudget(ULong.MAX_VALUE, 0uL, cancelled = { observed++ == stop }, record = true)
        val replay = budget.labelling(CANONICAL_CHECK)
        assertFailsWith<ReadCancelled> { replay.replay(own.entries) }
        assertEquals(own.entries.take(stop), replay.entries)
        assertEquals(replay.entries.sumOf { it.second.toULong() }, budget.spent(LABELLING))
    }
}
