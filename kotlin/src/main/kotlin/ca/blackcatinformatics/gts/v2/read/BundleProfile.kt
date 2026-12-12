// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/** Per-file consumption of item and byte allowances. The two work credits live in the shared [WorkBudget]. */
data class ReadUsage(
    val items: ULong = 0uL, val decoded: ULong = 0uL, val rebuilt: ULong = 0uL,
    val formed: ULong = 0uL, val labelled: ULong = 0uL,
) {
    fun remaining(capacity: ContentCapacity): ContentCapacity = capacity.copy(
        itemsPerRead = capacity.itemsPerRead - items,
        decodedBytesPerRead = capacity.decodedBytesPerRead - decoded,
        rebuiltBytesPerRead = capacity.rebuiltBytesPerRead - rebuilt,
        formedBytesPerRead = capacity.formedBytesPerRead - formed,
        labelledBytesPerRead = capacity.labelledBytesPerRead - labelled,
        access = Access.WHOLE,
    )
}

/** A PF-bundle stop diagnostic outside read_stopped. An untagged boundary has no [stage]. */
data class NestedStop(val name: BlobName, val depth: Int, val stage: Int?)

/** One nested result, retained separately from the result of the file that contained it (PF-bundle §4). */
class NestedResult(val name: BlobName, val depth: Int, val view: WireBytes) {
    constructor(name: BlobName, depth: Int, result: ByteArray) : this(name, depth, WireBytes.of(result))
    val result: ByteArray get() = view.toByteArray()
}

internal class BundleTerms(val reportingSegment: Int, val checks: ULong) {
    private val failures = IntArray(6)
    val children = HashMap<BlobName, Int>()
    val sources = HashMap<BlobName, BlobDeclaration>()

    fun add(fold: ContentFold) {
        val data = ProfileDataset(fold)
        val entries = fold.blobs.entries.associateBy { it.name }
        val bytes = fold.blobDeclarations.filter { it.stored != null || it.rebuilt != null }.associateBy { it.name }
        for (term in data.members("https://w3id.org/gts/pf/bundle#NestedFile")) {
            val binding = data.bindings(term).singleOrNull()?.referent as? BlobReference
            if (binding == null) { failures[1]++; continue }
            val name = BlobName(binding.algorithm, binding.digest)
            val entry = entries[name]
            when {
                entry != null && entry.length > (1uL shl 32) -> if (checks >= 2uL) failures[2]++
                entry == null || entry.state == BlobState.EXTERNAL || entry.state == BlobState.INCOMPLETE -> if (checks >= 3uL) failures[3]++
                entry.state == BlobState.COMPLETE -> {
                    if (checks >= 4uL) children[name] = children.getOrDefault(name, 0) + 1
                    sources[name] = bytes.getValue(name)
                }
            }
        }
    }

    fun complete(file: FileResult, nodes: Map<BlobName, BundleNode>, overDepth: Set<BlobName>, limited: Set<BlobName>): FileResult {
        for ((name, count) in children) {
            if (name in limited) continue
            val child = nodes[name]
            if (child != null && child.invalid) failures[4] += count
            else if (checks >= 5uL && (child == null || name in overDepth)) failures[5] += count
        }
        val findings = ProfileFindings(4uL, checks)
        for (check in 1..5) if (failures[check] != 0) findings.report(check, count = failures[check].toULong())
        if (findings.records.isEmpty()) return file
        val segments = file.segments.toMutableList()
        val old = segments[reportingSegment]
        segments[reportingSegment] = old.copy(findings = sortFindings(old.findings + findings.records))
        return file.copy(segments = segments)
    }
}

internal class BundleNode(
    val read: TypedRead,
    val usage: ReadUsage = ReadUsage(),
    val terms: BundleTerms? = null,
    val invalid: Boolean = true,
    val capacityLimited: Boolean = false,
)

internal fun bundleNode(read: ContentRead, file: FileResult, capacity: ContentCapacity, inputs: ReadInputs): BundleNode {
    val checkCount = inputs.profiles.firstOrNull { it.first == 4uL }?.second
    val reporting = read.wire.segments.indexOfLast { it.opener.identifier != null && it.opener.header?.profile == 4uL }
    val terms = if (checkCount != null && reporting >= 0 && !capacity.forward) BundleTerms(reporting, checkCount) else null
    if (read.fold != null) terms?.add(read.fold)
    val invalid = file.segments.isEmpty() || read.wire.segments.any { it.opener.identifier == null } ||
        file.findings.any { it.code in 8..10 }
    val limited = checkCount != null && checkCount >= 4uL && (
        file.findings.any { it.code == 20 } || file.segments.any { s ->
            s.findings.any { it.code == 20 } || s.frames.any { frame -> frame.findings.any { it.code == 20 } }
        }
    )
    return BundleNode(TypedRead.Completed(file, read.admittedKeys), read.usage, terms, invalid, limited)
}

/** All ancestors of a file inherit its withheld capacity judgment or its over-depth subtree. */
private fun ancestors(initial: Set<BlobName>, parents: Map<BlobName, List<BlobName>>): Set<BlobName> {
    val found = initial.toMutableSet()
    val pending = ArrayDeque(initial)
    while (pending.isNotEmpty()) for (parent in parents[pending.removeFirst()].orEmpty()) {
        if (found.add(parent)) pending.addLast(parent)
    }
    return found
}

internal fun readBundle(outer: BundleNode, capacity: ContentCapacity, inputs: ReadInputs, setup: ReadSetup): TypedRead {
    val terms = outer.terms ?: return outer.read
    val nodes = LinkedHashMap<BlobName, BundleNode>()
    val capacities = HashMap<BlobName, ContentCapacity>()
    val depths = HashMap<BlobName, Int>()
    var remaining = outer.usage.remaining(capacity)
    var next = terms.sources.toMutableMap()
    terms.sources.clear()
    val outerRead = outer.read as TypedRead.Completed
    val nestedInputs = inputs.copy(readFailure = null)
    val ordering = compareBy<BlobName> { it.algorithm }.thenComparator { a, b -> compareByteArrays(a.digest.bytes, b.digest.bytes) }
    for (depth in 1..4) {
        val level = next
        next = HashMap()
        for (name in level.keys.sortedWith(ordering)) {
            if (name in nodes) continue
            val childCapacity = remaining.copy(
                labellingUnits = capacity.labellingUnits - setup.budget.spent(LABELLING),
                cryptographicUnits = capacity.cryptographicUnits - setup.budget.spent(CRYPTOGRAPHIC),
            )
            val child = try {
                setup.admitChild()
                readOneFile(childCapacity, nestedInputs, setup) { checkNotNull(level.getValue(name).source()) }
            } catch (stop: BudgetExhausted) {
                return TypedRead.Stopped(stop.refusal.encode(), NestedStop(name, depth, stop.refusal.stage))
            } catch (stop: ReadCancelled) {
                return TypedRead.Stopped(stop.encode(), NestedStop(name, depth, stop.stage))
            }
            inputs.observeCancellation()
            nodes[name] = child
            capacities[name] = childCapacity
            depths[name] = depth
            remaining = child.usage.remaining(remaining)
            if (!child.invalid) child.terms?.let { next.putAll(it.sources); it.sources.clear() }
        }
        if (next.isEmpty()) break
    }
    inputs.observeCancellation()
    val parents = if (terms.checks >= 4uL) nodes.entries.filter { !it.value.invalid }.flatMap { (name, node) ->
        node.terms?.children?.keys.orEmpty().map { child -> child to name }
    }.groupBy({ it.first }, { it.second }) else emptyMap()
    val overDepth = if (terms.checks >= 5uL) ancestors(parents.keys - nodes.keys, parents) else emptySet()
    val limited = if (terms.checks >= 4uL) ancestors(nodes.filterValues { it.capacityLimited }.keys, parents) else emptySet()
    val declaration = nestedInputs.declaration()
    val nested = nodes.map { (name, node) ->
        inputs.observeCancellation()
        val (file, keys) = when (val read = node.read) {
            is TypedRead.Completed -> encodeFile(node.terms?.complete(read.file, nodes, overDepth, limited) ?: read.file) to read.keys
            is TypedRead.FirstGeneration -> firstGenerationFile(read.resultView) to read.keys
            is TypedRead.Stopped -> return read
        }
        NestedResult(name, depths.getValue(name), CborOut.encodeView(readRecord(declaration, capacities.getValue(name), file, keys)))
    }
    return TypedRead.Completed(terms.complete(outerRead.file, nodes, overDepth, limited), outerRead.keys, nested)
}
