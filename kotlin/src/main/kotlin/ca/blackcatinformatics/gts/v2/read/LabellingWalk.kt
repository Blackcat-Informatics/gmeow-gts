// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** The sequential L1 walk and its exact refusal boundary. */

typealias Permutation = Map<ByteKey, ByteKey>

private const val WITNESS_MEMORY = 1 shl 22
private const val MIN_WITNESSES = 8

/** A limit refusal carrying the first charge that crossed the threshold. */
class LabellingLimitRefused(val brokenBy: List<Failure>, val source: ByteKey, val nodes: Long, val units: ULong) :
    LabellingRefused("limit", "units")

/** The ceiling of a walk and the units charged so far, saturating at `2^64 - 1`. */
class WalkBudget(val ceiling: ULong, val brokenBy: List<Failure>) {
    var units: ULong = 0uL
    var source: ByteKey = ByteKey(ByteArray(0))
    var nodes: Long = 0

    fun charge(amount: Long) {
        if (amount == 0L) return
        units = saturatingAdd(units, amount.toULong())
        if (units > ceiling) {
            check(nodes > 0 && brokenBy.isNotEmpty())
            throw LabellingLimitRefused(brokenBy, source, nodes, units)
        }
    }
}

class Walked(val call: Call, val maps: List<Permutation>)

/** One fixing of the walk: the component, its singletons and the call it belongs to. */
class FixRequest(
    val component: RefinedComponent,
    val fixed: List<ByteKey>,
    val smallest: ByteKey,
    val refinementUnits: Long,
    val firstTarget: List<ByteKey>,
)

/** Maps the nodes of one certificate to the other's nodes at equal positions. */
fun align(first: Call, second: Call): Permutation {
    val left = first.orderedNodes().toList()
    val right = second.orderedNodes().toList()
    check(left.size == right.size) { "zip() argument 2 is shorter or longer than argument 1" }
    val moved = LinkedHashMap<ByteKey, ByteKey>()
    for (index in left.indices) if (left[index] != right[index]) moved[left[index]] = right[index]
    return moved
}

/** Joins the nodes of a map that lie in the target cell and records the map as known. */
private fun joinMap(moved: Permutation, target: Set<ByteKey>, orbits: TwinClasses, known: MutableList<Permutation>) {
    for ((node, image) in moved) {
        if (node in target) {
            check(image in target)
            orbits.join(node, image)
        }
    }
    known.add(moved)
}

class ComponentWalk(val search: Search, val budget: WalkBudget, val meter: Meter? = null) {
    /** The search-free run has its own classes. */
    private val twins = TwinClasses()

    fun run(): Walked {
        budget.charge(search.top.startUnits)
        budget.charge(search.top.refinementUnits)
        return driveCalls(search.top) { component -> CallFrame<Walked> { frame -> call(frame, component) } }
    }

    private suspend fun SequenceScope<RefinedComponent>.call(frame: CallFrame<Walked>, component: RefinedComponent): Walked {
        val fixed = singletons(component)
        val smallest = smallestSource(component)
        if (fixed.isNotEmpty()) {
            return fix(frame, FixRequest(component, fixed, smallest, 0, emptyList()), null)!!
        }
        return branch(frame, component, component.nodeCells[0].sorted(), smallest)
    }

    private suspend fun SequenceScope<RefinedComponent>.branch(
        frame: CallFrame<Walked>,
        component: RefinedComponent,
        target: List<ByteKey>,
        smallest: ByteKey,
    ): Walked {
        val free = HashSet<ByteKey>()
        for (cell in component.nodeCells) free.addAll(cell)
        val targetNodes = target.toHashSet()
        val witnessLimit = maxOf(WITNESS_MEMORY / free.size, MIN_WITNESSES)
        val witnesses = ArrayList<Call>()
        val known = ArrayList<Permutation>()
        val orbits = TwinClasses()
        var best: Walked? = null
        // The explored children whose certificate equals the best so far.
        var tied = ArrayList<ByteKey>()
        for (vertex in target) {
            // An orbit representative is always its least source identifier.
            if (orbits.representative(vertex) != vertex) continue
            val child = individualize(search.source, component, search.positions, vertex, meter)
            budget.charge(child.refinementUnits)
            val firstTarget = if (vertex == target[0]) target else emptyList()
            val request = FixRequest(child, singletons(child), smallest, child.refinementUnits, firstTarget)
            val result = fix(frame, request, best?.call) ?: continue
            meter?.debit("search_witnesses", witnesses.size * (1 + blocks(result.call.weight)))
            val previous = witnesses.firstOrNull { compareCertificates(it, result.call) == 0 }
            if (previous != null) {
                meter?.debit("map_check", lineUnits(search, component))
                addMaps(listOf(align(previous, result.call)), free, targetNodes, orbits, known)
            } else if (witnesses.size < witnessLimit) {
                witnesses.add(result.call)
            }
            inheritMaps(result.maps, free, targetNodes, orbits, known)
            mergeTwins(target, orbits)
            val comparison = if (best == null) -1 else compareCertificates(result.call, best.call)
            if (comparison < 0) {
                best = result
                tied = arrayListOf(vertex)
            } else if (comparison == 0) {
                tied.add(vertex)
            }
        }
        val winner = best!!
        // The attaining set is the union of the orbits of the explored attaining children (L1 10.1,
        // Lemma M). Every member of the target cell is explored or in the orbit of an explored child,
        // so the count is exact at every size of the call, including above 2,048 free nodes, where a
        // witness that the cap does not keep names no map and two attaining children can stay in
        // separate orbits. The count uses only the comparisons the walk has already made.
        val roots = tied.map { orbits.representative(it) }.toHashSet()
        val attaining = target.count { orbits.representative(it) in roots }
        return Walked(winner.call.copy(targetSize = target.size, attaining = attaining), known)
    }

    private suspend fun SequenceScope<RefinedComponent>.fix(frame: CallFrame<Walked>, request: FixRequest, best: Call?): Walked? {
        val component = request.component
        val fixed = request.fixed
        search.position(fixed)
        try {
            var free = 0L
            if (meter != null) free = debitFixing(search, meter, component, fixed)
            val (entries, fixUnits) = search.entries(component, fixed)
            val entryUnits = entries.sumOf { 1 + (it.encoded.size + 7) / 8 }.toLong()
            if (best != null && comparePrefix(fixed.size, entries, best.fixed.size, best.entries) > 0) {
                budget.charge(fixUnits + entryUnits)
                return null
            }
            if (meter != null && free != 0L) meter.debit("split_remainder", free)
            val (remainder, splitUnits) = search.nest(component)
            budget.charge(fixUnits + entryUnits + splitUnits)
            if (request.firstTarget.isNotEmpty()) testTwins(request.firstTarget)
            val nested = ArrayList<Walked>()
            for (child in remainder) nested.add(nestedResult(frame, child))
            var weight = 0L
            if (meter != null) weight = debitCompletion(search, meter, component, entries, nested.map { it.call })
            nested.sortWith(Comparator { a, b -> compareNested(a.call, b.call) })
            val call =
                Call(
                    fixed,
                    entries,
                    nested.map { it.call },
                    request.smallest,
                    request.refinementUnits,
                    fixUnits + splitUnits,
                    weight = weight,
                )
            return Walked(call, carried(nested))
        } finally {
            search.unposition(fixed)
        }
    }

    private fun testTwins(target: List<ByteKey>) {
        val first = target[0]
        val index = search.permutationIndex()
        var units = 0L
        for (vertex in target.drop(1)) {
            if (twins.representative(first) == twins.representative(vertex)) continue
            meter?.debit("twin_test", index.charge(first, vertex))
            val (passes, charge) = index.test(first, vertex)
            units += charge
            if (passes) twins.join(first, vertex)
        }
        budget.charge(units)
    }

    private fun mergeTwins(target: List<ByteKey>, orbits: TwinClasses) {
        val representatives = HashMap<ByteKey, ByteKey>()
        for (vertex in target) {
            val root = twins.representative(vertex)
            orbits.join(representatives.getOrPut(root) { vertex }, vertex)
        }
    }

    /**
     * The maps the nested calls carry, and the exchange of each pair of equal neighbours that preserves the lines.
     * The check of an exchange map is debited once, by `debitCompletion` (L1 8.6 item 11, `equal * line_units`); the
     * check itself charges nothing here. The maps that the nested calls carry are not checked again.
     */
    private fun carried(nested: List<Walked>): List<Permutation> {
        val maps = ArrayList<Permutation>()
        for (item in nested) maps.addAll(item.maps)
        for ((left, right) in nested.zipWithNext()) {
            if (compareCertificates(left.call, right.call) == 0) {
                val exchange = align(left.call, right.call)
                val moved = LinkedHashMap(exchange)
                for ((node, image) in exchange) moved[image] = node
                if (search.permutationIndex().preserves(moved)) maps.add(moved)
            }
        }
        return maps
    }

    /** Checks each map formed at this call and joins the ones that pass; the caller debits the check (L1 8.6 item 11). */
    private fun addMaps(
        maps: Iterable<Permutation>,
        free: Set<ByteKey>,
        target: Set<ByteKey>,
        orbits: TwinClasses,
        known: MutableList<Permutation>,
    ) {
        val index = search.permutationIndex()
        for (moved in maps) {
            if (free.containsAll(moved.keys) && index.preserves(moved)) joinMap(moved, target, orbits, known)
        }
    }

    /** Joins the maps a completed child carries, without a second check: each was checked and debited when formed. */
    private fun inheritMaps(maps: Iterable<Permutation>, free: Set<ByteKey>, target: Set<ByteKey>, orbits: TwinClasses, known: MutableList<Permutation>) {
        for (moved in maps) {
            if (free.containsAll(moved.keys)) joinMap(moved, target, orbits, known)
        }
    }
}

/** Walks every top component in source order and returns the certificates and the charged total. */
fun walk(prepared: PreparedInput, limit: ULong): Pair<List<ComponentCertificate>, ULong> {
    val searches = ArrayList<SearchRun>()
    for ((partition, dimensions) in prepared.components) {
        val search = Search(prepared.source, prepared.lineNodes, partition)
        searches.add(SearchRun(search, dimensions, search.firstFailures(dimensions)))
    }
    val brokenBy = searches.flatMap { s -> s.diagnostic.map { it.failure } }.sorted()
    // The input split is the first charge and is at most the already computed allowance.
    val budget = WalkBudget(maxOf(limit, prepared.allowance), brokenBy)
    budget.charge(prepared.splitUnits)
    val components = ArrayList<ComponentCertificate>()
    for (item in searches) {
        budget.source = smallestSource(item.search.top)
        budget.nodes = item.dimensions.blankNodes
        val result = ComponentWalk(item.search, budget).run()
        components.add(certifiedComponent(result.call, item.search.top, item.dimensions, item.diagnostic))
    }
    return orderComponents(components) to budget.units
}

/** A search with its dimensions and the diagnostic of its search-free run. */
class SearchRun(val search: Search, val dimensions: ComponentDimensions, val diagnostic: List<Diagnostic>)
