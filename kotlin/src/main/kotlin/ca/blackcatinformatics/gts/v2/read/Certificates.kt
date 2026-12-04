// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes
import java.math.BigInteger
import org.bouncycastle.crypto.digests.Blake3Digest
import org.bouncycastle.crypto.params.Blake3Parameters

/** L1 certificate search and canonical positions. */

private const val COMPONENT_CONTEXT = "nested-refinement-labelling 1 component"

/** One entry of a certificate: the largest position that the line names and its fixed encoding. */
class CertificateEntry(val maximum: Int, val encoded: WireBytes)

fun compareCertificateEntry(left: CertificateEntry, right: CertificateEntry): Int {
    val order = left.maximum.compareTo(right.maximum)
    return if (order != 0) order else left.encoded.compareTo(right.encoded)
}

fun compareEntries(left: List<CertificateEntry>, right: List<CertificateEntry>): Int {
    val shared = minOf(left.size, right.size)
    for (index in 0 until shared) {
        val order = compareCertificateEntry(left[index], right[index])
        if (order != 0) return order
    }
    return left.size.compareTo(right.size)
}

/** Compares `(len(fixed), entries)` pairs as Python compares tuples. */
fun comparePrefix(leftFixed: Int, leftEntries: List<CertificateEntry>, rightFixed: Int, rightEntries: List<CertificateEntry>): Int {
    val order = leftFixed.compareTo(rightFixed)
    return if (order != 0) order else compareEntries(leftEntries, rightEntries)
}

/**
 * The fixed nodes, certificate and structural data for one result-path call. A call is its own
 * identity: two calls are equal only when they are the same object.
 */
data class Call(
    val fixed: List<ByteKey>,
    val entries: List<CertificateEntry>,
    val nested: List<Call>,
    val smallestRank: Int,
    val refinementUnits: Long,
    val fixUnits: Long,
    val targetSize: Int = 0,
    val attaining: Int = 0,
    val weight: BigInteger = BigInteger.ZERO,
) {
    override fun equals(other: Any?): Boolean = this === other

    override fun hashCode(): Int = System.identityHashCode(this)

    /** Encodes the certificate in preorder without recursing into nested calls. */
    fun certificateChunks(): Sequence<WireBytes> =
        sequence {
            for (call in preorder()) {
                yield(WireBytes.of(uint(call.fixed.size.toLong())))
                yield(WireBytes.of(uint(call.entries.size.toLong())))
                for (entry in call.entries) {
                    yield(WireBytes.of(uint(entry.maximum.toLong())))
                    yield(entry.encoded)
                }
                yield(WireBytes.of(uint(call.nested.size.toLong())))
            }
        }

    fun preorder(): Sequence<Call> =
        sequence {
            val stack = ArrayList<Iterator<Call>>()
            stack.add(listOf(this@Call).iterator())
            while (stack.isNotEmpty()) {
                val iterator = stack.last()
                if (!iterator.hasNext()) {
                    stack.removeLast()
                } else {
                    val call = iterator.next()
                    yield(call)
                    if (call.nested.isNotEmpty()) stack.add(call.nested.iterator())
                }
            }
        }

    /** Visits the nodes in final position order within the call. */
    fun orderedNodes(): Sequence<ByteKey> = preorder().flatMap { it.fixed.asSequence() }
}

/** Compares typed certificates in the order of L1 section 6.3. */
fun compareCertificates(left: Call, right: Call): Int {
    val stack = ArrayList<Iterator<Pair<Call?, Call?>>>()
    stack.add(listOf<Pair<Call?, Call?>>(left to right).iterator())
    while (stack.isNotEmpty()) {
        val iterator = stack.last()
        if (!iterator.hasNext()) {
            stack.removeLast()
            continue
        }
        val (lhs, rhs) = iterator.next()
        if (lhs === rhs) continue
        if (lhs == null) return -1
        if (rhs == null) return 1
        val order = comparePrefix(lhs.fixed.size, lhs.entries, rhs.fixed.size, rhs.entries)
        if (order != 0) return order
        if (lhs.nested.isNotEmpty() || rhs.nested.isNotEmpty()) {
            val width = maxOf(lhs.nested.size, rhs.nested.size)
            stack.add((0 until width).map { lhs.nested.getOrNull(it) to rhs.nested.getOrNull(it) }.iterator())
        }
    }
    return 0
}

fun compareNested(left: Call, right: Call): Int {
    val order = compareCertificates(left, right)
    return if (order != 0) order else left.smallestRank.compareTo(right.smallestRank)
}

/**
 * One suspended call frame of the explicit evaluation stack. The body yields each nested component
 * that it needs a result for; [driveCalls] evaluates the nested frame and sends the result back.
 */
class CallFrame<R>(body: suspend SequenceScope<RefinedComponent>.(CallFrame<R>) -> R) {
    private var sent: Any? = null
    private var completed: Any? = null
    private val steps: Iterator<RefinedComponent> = sequence { completed = body(this, this@CallFrame) }.iterator()
    private var child: RefinedComponent? = null

    /** Resumes the body; returns whether it stopped at a nested component, held in [pending]. */
    fun advance(): Boolean {
        if (!steps.hasNext()) return false
        child = steps.next()
        return true
    }

    val pending: RefinedComponent get() = child!!

    fun send(value: Any?) {
        sent = value
    }

    @Suppress("UNCHECKED_CAST")
    fun received(): R = sent as R

    @Suppress("UNCHECKED_CAST")
    fun result(): R = completed as R
}

/** Yields `component` to the driver and returns the result of its evaluation. */
suspend fun <R> SequenceScope<RefinedComponent>.nestedResult(frame: CallFrame<R>, component: RefinedComponent): R {
    yield(component)
    return frame.received()
}

/** Evaluates nested call frames without recursion. */
fun <R> driveCalls(component: RefinedComponent, visit: (RefinedComponent) -> CallFrame<R>): R {
    val stack = ArrayList<CallFrame<R>>()
    stack.add(visit(component))
    var nested: Any? = null
    var sending = false
    while (stack.isNotEmpty()) {
        val top = stack.last()
        if (sending) top.send(nested)
        if (top.advance()) {
            stack.add(visit(top.pending))
            sending = false
        } else {
            stack.removeLast()
            nested = top.result()
            sending = true
        }
    }
    @Suppress("UNCHECKED_CAST")
    return nested as R
}

/** The sizes of one fixing (L1 8.1 (c), (d) and 8.6 items 5 and 6). */
class Plan(val fixUnits: Long, val entryLengths: List<BigInteger>, val remainder: Long) {
    val entryUnits: BigInteger get() = entryLengths.sumOf(::itemUnits)
}

fun singletons(component: RefinedComponent): List<ByteKey> = component.nodeCells.filter { it.size == 1 }.map { it.first() }

/** The certificate search of one top component. */
class Search(val source: LabellingInput, val lineNodes: List<Set<ByteKey>>, val top: RefinedComponent) {
    val positions: MutableMap<ByteKey, Int> = HashMap()
    val twinClasses = TwinClasses(source.ranks)
    private var twinIndex: TwinIndex? = null

    fun smallestSource(component: RefinedComponent): ByteKey =
        component.nodeCells.asSequence().flatten().minBy(source.ranks::getValue)

    fun orderedTarget(component: RefinedComponent): List<ByteKey> = component.nodeCells[0].sortedBy(source.ranks::getValue)

    /** Visits the search-free run, stopping the descent at each failed twin test. */
    fun firstFailures(dimensions: ComponentDimensions): List<Diagnostic> {
        val failures = ArrayList<Diagnostic>()
        val smallest = smallestSource(top)
        val stack = ArrayList<Iterator<RefinedComponent>>()
        stack.add(searchFreeNested(top, dimensions, smallest, failures))
        while (stack.isNotEmpty()) {
            val iterator = stack.last()
            if (!iterator.hasNext()) {
                stack.removeLast()
            } else {
                stack.add(searchFreeNested(iterator.next(), dimensions, smallest, failures))
            }
        }
        return failures
    }

    private fun searchFreeNested(
        start: RefinedComponent,
        dimensions: ComponentDimensions,
        smallest: ByteKey,
        failures: MutableList<Diagnostic>,
    ): Iterator<RefinedComponent> =
        sequence {
            var component = start
            var fixed = singletons(component)
            if (fixed.isEmpty()) {
                val target = orderedTarget(component)
                if (!testTwins(target, true)) {
                    val failure = Failure(positions.size, target.size, dimensions.blankNodes, dimensions.lines)
                    failures.add(Diagnostic(failure, smallest, target[0]))
                    return@sequence
                }
                component = individualize(component, target[0])
                fixed = singletons(component)
            }
            position(fixed)
            try {
                yieldAll(inheritComponents(source, component, positions))
            } finally {
                unposition(fixed)
            }
        }.iterator()

    fun solve(): Call = driveCalls(top) { component -> CallFrame { frame -> call(frame, component) } }

    private suspend fun SequenceScope<RefinedComponent>.call(frame: CallFrame<Call>, component: RefinedComponent): Call {
        val smallest = smallestSource(component)
        if (component.nodeCells.any { it.size == 1 }) return fix(frame, component, smallest, 0, null)!!
        val target = orderedTarget(component)
        var best: Call? = null
        var attaining = 0
        for ((vertex, count) in twinRepresentatives(target)) {
            val child = individualize(component, vertex)
            val result = fix(frame, child, smallest, child.refinementUnits, best) ?: continue
            val comparison = if (best == null) -1 else compareCertificates(result, best)
            if (comparison < 0) {
                best = result
                attaining = count
            } else if (comparison == 0) {
                attaining += count
            }
        }
        return best!!.copy(targetSize = target.size, attaining = attaining)
    }

    private fun twinRepresentatives(target: List<ByteKey>): List<Pair<ByteKey, Int>> {
        testTwins(target, false)
        val groups = LinkedHashMap<ByteKey, MutableList<ByteKey>>()
        for (vertex in target) groups.getOrPut(twinClasses.representative(vertex)) { ArrayList() }.add(vertex)
        // Classes are visited by their smallest source identifier.
        return groups.values.map { it[0] to it.size }
    }

    private fun testTwins(target: List<ByteKey>, stopOnFailure: Boolean): Boolean {
        val index = permutationIndex()
        val first = target[0]
        var allTwins = true
        for (vertex in target.drop(1)) {
            if (twinClasses.representative(first) != twinClasses.representative(vertex)) {
                val (passes, _) = index.test(first, vertex)
                if (passes) {
                    twinClasses.join(first, vertex)
                } else if (stopOnFailure) {
                    return false
                } else {
                    allTwins = false
                }
            }
        }
        return allTwins
    }

    /** Returns the twin index of the top component: its vertices and line set define a twin test. */
    fun permutationIndex(): TwinIndex {
        val held = twinIndex
        if (held != null) return held
        val created = TwinIndex(source, top.lineCells.flatten(), lineNodes)
        twinIndex = created
        return created
    }

    private suspend fun SequenceScope<RefinedComponent>.fix(
        frame: CallFrame<Call>,
        component: RefinedComponent,
        smallest: ByteKey,
        refinementUnits: Long,
        best: Call?,
    ): Call? {
        val fixed = singletons(component)
        if (best != null && fixed.size > best.fixed.size) return null
        position(fixed)
        try {
            val (entries, fixUnits) = entries(component, fixed)
            if (best != null && comparePrefix(fixed.size, entries, best.fixed.size, best.entries) > 0) return null
            val (remaining, splitUnits) = nest(component)
            val nested = ArrayList<Call>()
            for (child in remaining) nested.add(nestedResult(frame, child))
            nested.sortWith(::compareNested)
            return Call(fixed, entries, nested, source.ranks.getValue(smallest), refinementUnits, fixUnits + splitUnits)
        } finally {
            unposition(fixed)
        }
    }

    /** Discovers the nested components of a fixing and the units of the input split. */
    fun nest(component: RefinedComponent): Pair<List<RefinedComponent>, Long> {
        val remaining = inheritComponents(source, component, positions)
        val sizes = remaining.map { child -> child.nodeCells.sumOf { it.size.toLong() } + child.lineCells.sumOf { it.size.toLong() } }
        return remaining to sizes.sum() - (sizes.maxOrNull() ?: 0L)
    }

    /** Assigns the positions of `fixed` after the ones already held; [unposition] removes them. */
    fun position(fixed: List<ByteKey>) {
        val start = positions.size
        for ((index, node) in fixed.withIndex()) positions[node] = start + index
    }

    fun unposition(fixed: List<ByteKey>) {
        for (node in fixed) positions.remove(node)
    }

    /**
     * Sizes a proposed fixing before assigning its positions or forming any entries.
     */
    fun plan(component: RefinedComponent, fixed: List<ByteKey>): Plan {
        val removed = fixed.toHashSet()
        var units = fixed.size.toLong()
        val lengths = ArrayList<BigInteger>()
        for (cell in component.lineCells) {
            for (index in cell) {
                val nodes = lineNodes[index]
                units += nodes.count { it in removed }
                if (nodes.all { it in positions || it in removed }) {
                    val shape = source.exactShape(index)
                    lengths.add(shape.length + shape.occurrences.shiftLeft(3))
                    units += 1
                }
            }
        }
        val free = component.nodeCells.sumOf { it.size.toLong() } - fixed.size
        val lines = component.lineCells.sumOf { it.size.toLong() } - lengths.size
        return Plan(units, lengths, if (free != 0L) free + lines else 0L)
    }

    /** Forms the sorted entries of a fixing and its fix units; the call stands inside [position]. */
    fun entries(component: RefinedComponent, fixed: List<ByteKey>): Pair<List<CertificateEntry>, Long> {
        val removed = fixed.toHashSet()
        val entries = ArrayList<CertificateEntry>()
        var units = fixed.size.toLong()
        for (cell in component.lineCells) {
            for (index in cell) {
                val nodes = lineNodes[index]
                units += nodes.count { it in removed }
                if (nodes.all { it in positions }) {
                    val maximum = nodes.maxOf { positions.getValue(it) }
                    entries.add(CertificateEntry(maximum, source.mask(index, positions)))
                    units += 1
                }
            }
        }
        entries.sortWith(::compareCertificateEntry)
        return entries to units
    }
}

class ComponentCertificate(
    val identity: ByteKey,
    val call: Call,
    val startUnits: Long,
    val refinementUnits: Long,
    val dimensions: ComponentDimensions,
    val diagnostic: List<Diagnostic>,
)

class CanonicalNode(val position: Int, val component: ByteKey, val localPosition: Int, val copyIndex: Int)

/** Finds the minimum certificates and orders the top components by identity. */
fun componentCertificates(source: LabellingInput): List<ComponentCertificate> = solveComponents(prepareInput(source))

fun solveComponents(prepared: PreparedInput): List<ComponentCertificate> {
    val components = ArrayList<ComponentCertificate>()
    for ((partition, dimensions) in prepared.components) {
        val search = Search(prepared.source, prepared.lineNodes, partition)
        val diagnostic = search.firstFailures(dimensions)
        components.add(certifiedComponent(search.solve(), partition, dimensions, diagnostic))
    }
    return orderComponents(components)
}

fun certifiedComponent(
    call: Call,
    partition: RefinedComponent,
    dimensions: ComponentDimensions,
    diagnostic: List<Diagnostic>,
): ComponentCertificate {
    val digest = Blake3Digest(256)
    digest.init(Blake3Parameters.context(COMPONENT_CONTEXT.encodeToByteArray()))
    for (chunk in call.certificateChunks()) chunk.forEachChunk(0, chunk.size, digest::update)
    val identity = ByteArray(digest.digestSize)
    digest.doFinal(identity, 0)
    return ComponentCertificate(
        ByteKey(identity),
        call,
        partition.startUnits,
        partition.refinementUnits,
        dimensions,
        diagnostic,
    )
}

/** Orders components by identity, then by the smallest source identifier of the call. */
fun orderComponents(components: List<ComponentCertificate>): List<ComponentCertificate> =
    components.sortedWith(compareBy<ComponentCertificate> { it.identity }.thenBy { it.call.smallestRank })

/** Assigns positions in preorder and ranks copies within each identity. */
fun canonicalMap(components: List<ComponentCertificate>): Map<ByteKey, CanonicalNode> {
    val nodes = LinkedHashMap<ByteKey, CanonicalNode>()
    var start = 0
    while (start < components.size) {
        val identity = components[start].identity
        var end = start
        while (end < components.size && components[end].identity == identity) end += 1
        for (copyIndex in 0 until end - start) {
            for ((local, node) in components[start + copyIndex].call.orderedNodes().withIndex()) {
                nodes[node] = CanonicalNode(nodes.size, identity, local, copyIndex)
            }
        }
        start = end
    }
    return nodes
}
