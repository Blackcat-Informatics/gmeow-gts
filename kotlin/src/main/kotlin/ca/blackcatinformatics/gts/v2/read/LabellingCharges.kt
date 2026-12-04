// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.math.BigInteger

/** The labelling debits that the walk and the search-free pass share (L1 8.6). */

private val CERTIFICATE_FIXED_SIZE = BigInteger.valueOf(24)
private val ENTRY_FIXED_SIZE = BigInteger.valueOf(8)

/** Returns the start charges of the lines of a call (L1 8.1 (a)): one map check. */
fun lineUnits(search: Search, component: RefinedComponent): BigInteger =
    component.lineCells.sumOf { cell -> cell.sumOf { index -> itemUnits(search.source.exactShape(index).length) } }

/**
 * Debits the FIX-SUM and the entry sort of a fixing (L1 8.6 item 5).
 *
 * Returns the size of the free remainder for the debit of item 6, which the caller makes only when
 * it goes on to discover the nested components. The call precedes assigning the positions of the fixed nodes.
 */
fun debitFixing(search: Search, meter: Meter, component: RefinedComponent, fixed: List<ByteKey>): Long {
    val plan = search.plan(component, fixed)
    meter.debit("fix_sum", plan.fixUnits.toBigInteger() + plan.entryUnits)
    meter.debit("sort_entries", sortCharge(plan.entryLengths.map { ENTRY_FIXED_SIZE + it }))
    return plan.remainder
}

/** Orders nested calls and verifies each exchange immediately after its own debit. */
fun <T> completeChildren(
    search: Search,
    meter: Meter?,
    component: RefinedComponent,
    children: MutableList<T>,
    certificate: (T) -> Call,
): List<Permutation> {
    if (children.size < 2) return emptyList()
    meter?.debit("sort_children", sortCharge(children.map { ENTRY_FIXED_SIZE + certificate(it).weight }))
    children.sortWith { a, b -> compareNested(certificate(a), certificate(b)) }
    val exchanges = ArrayList<Permutation>()
    for (index in 1 until children.size) {
        val left = certificate(children[index - 1])
        val right = certificate(children[index])
        if (compareCertificates(left, right) != 0) continue
        meter?.debit("map_check", lineUnits(search, component))
        val exchange = align(left, right)
        val moved = LinkedHashMap(exchange)
        for ((node, image) in exchange) moved[image] = node
        if (search.permutationIndex().preserves(moved)) exchanges.add(moved)
    }
    return exchanges
}

/** Debits the completed certificate and returns its logical size. */
fun debitCertificate(meter: Meter, entries: List<CertificateEntry>, nested: List<Call>): BigInteger {
    val weight =
        CERTIFICATE_FIXED_SIZE +
            entries.sumOf { ENTRY_FIXED_SIZE + it.encoded.size.toBigInteger() } +
            nested.sumOf { it.weight }
    meter.debit("certificate", itemUnits(weight))
    return weight
}

/**
 * The search-free pass of one top component, debited event by event.
 *
 * A rule 3 call tests its target cell against the smallest source identifier until the first failure,
 * which it records and does not descend into. A call whose nested call did not complete does not
 * complete either.
 */
class SearchFreePass(private val search: Search, private val dimensions: ComponentDimensions, private val meter: Meter) {
    val failures: MutableList<Diagnostic> = ArrayList()

    fun run(): List<Diagnostic> {
        driveCalls(search.top) { component -> CallFrame<Call?> { frame -> call(frame, component) } }
        return ArrayList(failures)
    }

    private suspend fun SequenceScope<RefinedComponent>.call(frame: CallFrame<Call?>, start: RefinedComponent): Call? {
        var component = start
        val smallest = search.smallestSource(component)
        var refinementUnits = 0L
        var fixed = singletons(component)
        if (fixed.isEmpty()) {
            val target = search.orderedTarget(component)
            if (!tests(target)) {
                val failure = Failure(search.positions.size, target.size, dimensions.blankNodes, dimensions.lines)
                failures.add(Diagnostic(failure, search.smallestSource(search.top), target[0]))
                return null
            }
            component = individualize(component, target[0], meter)
            refinementUnits = component.refinementUnits
            fixed = singletons(component)
        }
        val remainder = debitFixing(search, meter, component, fixed)
        search.position(fixed)
        try {
            val (entries, fixUnits) = search.entries(component, fixed)
            if (remainder != 0L) meter.debit("split_remainder", remainder)
            val (remaining, _) = search.nest(component)
            val nested = ArrayList<Call>()
            var complete = true
            for (child in remaining) {
                val result = nestedResult(frame, child)
                if (result == null) complete = false else nested.add(result)
            }
            if (!complete) return null
            completeChildren(search, meter, component, nested) { it }
            val weight = debitCertificate(meter, entries, nested)
            return Call(fixed, entries, nested, search.source.ranks.getValue(smallest), refinementUnits, fixUnits, weight = weight)
        } finally {
            search.unposition(fixed)
        }
    }

    /** Tests the smallest member against the others; debits each test first. */
    private fun tests(target: List<ByteKey>): Boolean {
        val index = search.permutationIndex()
        val first = target[0]
        for (vertex in target.drop(1)) {
            if (search.twinClasses.representative(first) == search.twinClasses.representative(vertex)) continue
            meter.debit("twin_test", index.charge(first, vertex))
            val (passes, _) = index.test(first, vertex)
            if (!passes) return false
            search.twinClasses.join(first, vertex)
        }
        return true
    }
}
