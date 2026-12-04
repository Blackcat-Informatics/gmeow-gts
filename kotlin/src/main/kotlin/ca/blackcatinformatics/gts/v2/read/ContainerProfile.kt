// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

internal const val CONTAINER_NS = "https://w3id.org/gts/pf/container#"
private val kinds = setOf("RdfResource", "NonRdfResource", "ContainerResource", "Unreadable", "Absent")
private val exportProperties = setOf("previousExport", "root", "retrievedBy", "exportedAt", "complete")
private val observationProperties = setOf(
    "export", "resource", "retrievedIri", "kind", "retrievedAt", "lastModified", "mediaType", "entityTag",
    "graph", "status", "auxiliaryFor", "relationType", "contains", "parent", "managedPredicate",
)
private val requiredProperties = setOf("export", "resource", "kind", "retrievedAt", "root", "retrievedBy", "exportedAt", "complete")

internal fun containerChecks(read: ContentRead, output: ProfileFindings) {
    if (read.suppressFrames != 0) output.report(1, count = read.suppressFrames.toULong())
    if (!output.includes(2)) return
    val fold = read.fold ?: return
    ContainerChecks(ProfileDataset(fold), output).run(read)
}

private class ContainerChecks(val data: ProfileDataset, val output: ProfileFindings) {
    private val exports = data.members(CONTAINER_NS + "Export")
    private val observations by lazy { data.members(CONTAINER_NS + "Observation") }
    private val failed = Array(18) { HashSet<Int>() }

    fun objects(subject: Int, property: String): List<Int> = data.objects(subject, CONTAINER_NS + property)

    private fun kind(observation: Int): String? {
        val iri = objects(observation, "kind").singleOrNull()?.let(data::iri) ?: return null
        return iri.takeIf { it.startsWith(CONTAINER_NS) }?.removePrefix(CONTAINER_NS)?.takeIf { it in kinds }
    }

    fun run(read: ContentRead) {
        val chain = if (output.includes(3)) chain() else null
        if (output.includes(3) && chain == null) output.report(3, count = maxOf(1, exports.size).toULong())
        for (x in exports) {
            if (data.bindings(x).singleOrNull()?.referent !is StateReference) failed[2].add(x)
            if (output.includes(4) && (data.iri(x) == null || exportProperties.any { !validProperty(x, it) })) failed[4].add(x)
        }
        if (output.includes(5)) checkObservations()
        if (output.includes(11) && chain != null && (4..6).all { failed[it].isEmpty() }) currentState(chain)
        if (output.includes(15)) data.checkContainerStates(exports, observations, read.states, failed, output)
        for (check in 2..17) if (failed[check].isNotEmpty()) output.report(check, count = failed[check].size.toULong())
    }

    private fun checkObservations() {
        for (row in data.statements) {
            val pred = data.iri(row.predicate)?.takeIf { it.startsWith(CONTAINER_NS) }?.removePrefix(CONTAINER_NS)
            if ((pred in exportProperties && row.subject !in exports) || (pred in observationProperties && row.subject !in observations)) {
                failed[5].add(row.subject)
            }
        }
        val pairs = HashMap<Pair<Int, Int>, Int>()
        val graphs = HashMap<Int, MutableSet<Int>>()
        for (o in observations) {
            if (observationProperties.any { !validProperty(o, it) }) failed[5].add(o)
            if (!output.includes(6)) continue
            val e = objects(o, "export").singleOrNull()
            val r = objects(o, "resource").singleOrNull()
            if (e != null && r != null) {
                val previous = pairs.put(e to r, o)
                if (previous != null) { failed[6].add(previous); failed[6].add(o) }
            }
            if (!output.includes(7)) continue
            val k = kind(o)
            if (k != null && !kindContent(o, k)) failed[7].add(o)
            if (output.includes(8)) for (g in objects(o, "graph")) graphs.getOrPut(g) { HashSet() }.add(o)
        }
        for (owners in graphs.values) if (owners.size > 1) failed[8].addAll(owners)
        if (output.includes(9)) failed[9].addAll(data.visible.namedGraphs - graphs.keys)
        if (output.includes(10)) failed[10].addAll(sharedGraphBlanks(data, graphs))
    }

    private fun validProperty(subject: Int, property: String): Boolean {
        val values = objects(subject, property)
        val required = property in requiredProperties || (property == "relationType" && objects(subject, "auxiliaryFor").isNotEmpty())
        if ((required && values.size != 1) || (property !in setOf("contains", "managedPredicate") && values.size > 1)) return false
        if (property == "relationType" && !required && values.isNotEmpty()) return false
        return values.all {
            when (property) {
                "export", "previousExport" -> it in exports && data.iri(it) != null
                "root", "retrievedBy", "resource", "retrievedIri", "auxiliaryFor", "parent", "contains", "managedPredicate" -> data.iri(it) != null
                "exportedAt", "retrievedAt", "lastModified" -> data.value(it, 4) != null
                "complete" -> data.value(it, 1) != null
                "kind" -> data.iri(it)?.let { iri -> iri.startsWith(CONTAINER_NS) && iri.removePrefix(CONTAINER_NS) in kinds } == true
                "mediaType", "entityTag", "relationType" -> data.octets(it)?.isNotEmpty() == true
                "status" -> data.value(it, 2) != null
                "graph" -> data.isNode(it)
                else -> throw IllegalArgumentException("unknown container property $property")
            }
        }
    }

    private fun chain(): List<Int>? {
        val next = HashMap<Int, Int>()
        var first: Int? = null
        for (x in exports) {
            val previous = objects(x, "previousExport")
            if (previous.isEmpty()) {
                if (first != null) return null
                first = x
            } else {
                val p = previous.singleOrNull() ?: return null
                if (p !in exports || next.put(p, x) != null) return null
            }
        }
        val order = ArrayList<Int>()
        var x = first ?: return null
        while (true) {
            order.add(x)
            x = next[x] ?: break
        }
        return order.takeIf { it.size == exports.size }
    }

    private fun kindContent(o: Int, kind: String): Boolean {
        val graphs = objects(o, "graph").size
        val bindings = data.bindings(o)
        if (kind == "NonRdfResource") {
            if (bindings.singleOrNull()?.referent !is BlobReference || objects(o, "mediaType").isEmpty()) return false
        } else if (bindings.isNotEmpty()) return false
        if ((kind != "ContainerResource" && objects(o, "contains").isNotEmpty()) ||
            (objects(o, "status").size > if (kind == "Unreadable") 1 else 0)) return false
        if (kind == "Absent" && listOf("mediaType", "entityTag", "lastModified").any { objects(o, it).isNotEmpty() }) return false
        return when (kind) {
            "RdfResource" -> graphs == 1
            "ContainerResource" -> graphs <= 1
            else -> graphs == 0
        }
    }

    private fun currentState(chain: List<Int>) {
        val byExport = observations.groupBy { objects(it, "export").single() }
        val current = HashMap<Int, Int>()
        for (x in chain) for (o in byExport[x].orEmpty()) current[objects(o, "resource").single()] = o
        val live = current.filterValues { kind(it) != "Absent" }
        val edges = HashMap<Int, MutableSet<Int>>()
        fun edge(from: Int, to: Int) { edges.getOrPut(from) { HashSet() }.add(to) }
        for ((r, o) in live) {
            val auxiliary = objects(o, "auxiliaryFor")
            if (auxiliary.any { it !in live }) failed[11].add(o)
            if (!output.includes(12)) continue
            val contains = objects(o, "contains")
            if (contains.any { it !in current }) failed[12].add(o)
            if (!output.includes(13)) continue
            for (target in contains) if (target in live) edge(r, target)
            for (source in objects(o, "parent") + auxiliary) edge(source, r)
        }
        if (!output.includes(13)) return
        val pending = ArrayDeque(objects(chain.last(), "root"))
        val reachable = HashSet<Int>()
        while (pending.isNotEmpty()) {
            val r = pending.removeFirst()
            if (reachable.add(r)) pending.addAll(edges[r].orEmpty())
        }
        for ((r, o) in live) if (r !in reachable) failed[13].add(o)
    }
}
