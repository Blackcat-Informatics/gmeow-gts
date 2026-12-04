// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

private const val FILES_NS = "https://w3id.org/gts/pf/files#"
private val fileKinds = setOf("Directory", "RegularFile", "SymbolicLink", "HardLink", "Fifo", "BlockDevice", "CharacterDevice", "Socket")
private val permissions = setOf(
    "OwnerRead", "OwnerWrite", "OwnerExecute", "GroupRead", "GroupWrite", "GroupExecute",
    "OtherRead", "OtherWrite", "OtherExecute", "SetUserId", "SetGroupId", "Sticky",
)

private val recordFields = mapOf(
    "extendedAttribute" to listOf("attributeName", "attributeValue"),
    "archiveRecord" to listOf("recordKey", "recordValue"),
)
private val requiredByKind = mapOf(
    "CharacterDevice" to listOf("deviceMajor", "deviceMinor"),
    "BlockDevice" to listOf("deviceMajor", "deviceMinor"),
    "SymbolicLink" to listOf("linkTarget"),
    "HardLink" to listOf("hardLinkOf"),
)
private val domainKinds = requiredByKind.entries.flatMap { (kind, names) -> names.map { it to kind } }
    .groupBy({ it.first }, { it.second })
private val recordOwners = recordFields.entries.flatMap { (relation, fields) -> fields.map { it to relation } }.toMap()
private val fileProperties = setOf(
    "path", "kind", "permission", "modified", "ownerId", "groupId", "ownerName", "groupName",
    "deviceMajor", "deviceMinor", "linkTarget", "hardLinkOf", "extendedAttribute", "archiveRecord",
    "attributeName", "attributeValue", "recordKey", "recordValue",
)
private val functionalProperties = fileProperties - setOf("path", "kind", "permission", "extendedAttribute", "archiveRecord")

private class FilePathNode {
    val children = HashMap<Int, FilePathNode>()
    var directories = 0
    var entries = 0
}

/** PF-files §5 judges the default graph after visibility, once for the entire file. */
internal fun filesChecks(fold: ContentFold, output: ProfileFindings) {
    val data = ProfileDataset(fold)
    val entries = data.members(FILES_NS + "Entry")
    val failed = Array(12) { HashSet<Int>() }
    fun objects(subject: Int, property: String) = data.objects(subject, FILES_NS + property)
    val kinds = HashMap<Int, String>()
    val paths = HashMap<Int, List<Int>>()
    val tree = FilePathNode()
    for (entry in entries) {
        val path = objects(entry, "path").singleOrNull()?.let { filePath(data, it) }
        if (path == null) failed[1].add(entry)
        if (!output.includes(2)) continue
        val validPath = path?.all { ref ->
            val bytes = data.octets(ref)
            bytes != null && bytes.size > 0 && !(bytes.size <= 2 && (0 until bytes.size).all { bytes[it] == 0x2e.toByte() })
        } == true
        if (path != null && !validPath) failed[2].add(entry)
        if (!output.includes(3)) continue
        val node = if (path != null && validPath) {
            paths[entry] = path
            var leaf = tree
            for (member in path) leaf = leaf.children.getOrPut(member) { FilePathNode() }
            leaf.entries++
            leaf
        } else null
        if (!output.includes(4)) continue
        val kind = objects(entry, "kind").singleOrNull()?.let(data::iri)?.takeIf { it.startsWith(FILES_NS) }?.removePrefix(FILES_NS)
        if (node != null && kind == "Directory") node.directories++
        if (!output.includes(5)) continue
        if (kind !in fileKinds || (path?.isEmpty() == true && kind != "Directory")) {
            failed[5].add(entry)
        } else {
            kinds[entry] = checkNotNull(kind)
            if (!output.includes(6)) continue
            val bindings = data.bindings(entry)
            if (if (kind == "RegularFile") bindings.singleOrNull()?.referent !is BlobReference else bindings.isNotEmpty()) failed[6].add(entry)
            if (output.includes(7) && requiredByKind[kind].orEmpty().any { objects(entry, it).isEmpty() }) failed[7].add(entry)
        }
    }
    for ((entry, path) in paths) {
        var node = tree
        for ((index, member) in path.withIndex()) {
            if (output.includes(4) && index > 0 && node.directories == 0) failed[4].add(entry)
            node = node.children.getValue(member)
        }
        if (node.entries > 1) failed[3].add(entry)
    }
    if (output.includes(7)) checkFileProperties(data, entries, kinds, output, failed)
    for (check in 1..11) if (failed[check].isNotEmpty()) output.report(check, count = failed[check].size.toULong())
}

private fun checkFileProperties(
    data: ProfileDataset, entries: Set<Int>, kinds: Map<Int, String>, output: ProfileFindings, failed: Array<HashSet<Int>>,
) {
    fun objects(subject: Int, property: String) = data.objects(subject, FILES_NS + property)
    val owners = recordFields.keys.associateWith { relation ->
        val predicate = data.fold.terms.lookup(Iri(FILES_NS + relation))
        data.statements.filter { it.predicate == predicate }.groupBy({ it.obj }, { it.subject })
    }
    for ((relation, fields) in recordFields) {
        for ((record, subjects) in owners.getValue(relation)) {
            if (output.includes(8) && subjects.size > 1) failed[8].add(record)
            if (fields.any { objects(record, it).isEmpty() }) failed[7].add(record)
        }
        if (output.includes(11)) {
            val names = owners.getValue(relation).keys.associateWith { objects(it, fields.first()).toHashSet() }
            val sharedPairs = HashMap<Pair<Int, Int>, Boolean>()
            for (entry in entries) {
                val records = objects(entry, relation)
                if (records.size < 2) continue
                val duplicate = if (records.size == 2 && records.all { owners.getValue(relation).getValue(it).size > 1 }) {
                    val first = minOf(records[0], records[1])
                    val second = maxOf(records[0], records[1])
                    sharedPairs.getOrPut(first to second) { duplicateNames(records, names) }
                } else {
                    duplicateNames(records, names)
                }
                if (duplicate) failed[11].add(entry)
            }
        }
    }
    for (row in data.statements) {
        val pred = data.iri(row.predicate)?.takeIf { it.startsWith(FILES_NS) }?.removePrefix(FILES_NS) ?: continue
        if (pred !in fileProperties) continue
        val subject = row.subject
        if (pred in functionalProperties && objects(subject, pred).size != 1) failed[7].add(subject)
        if (!output.includes(8)) continue
        val recordOwner = recordOwners[pred]
        val correctDomain = when {
            recordOwner != null -> subject in owners.getValue(recordOwner)
            pred in domainKinds -> kinds[subject] in domainKinds.getValue(pred)
            else -> subject in entries
        }
        if (!correctDomain) failed[8].add(subject)
        if (output.includes(9) && !fileRange(data, pred, row.obj)) failed[9].add(subject)
        if (output.includes(10) && pred == "hardLinkOf" && kinds[subject] == "HardLink" && kinds[row.obj] != "RegularFile") failed[10].add(subject)
    }
}

/** Probe the largest record's existing set. A large record shared by many entries needs no rescan. */
private fun duplicateNames(records: List<Int>, names: Map<Int, Set<Int>>): Boolean {
    val largest = records.maxBy { names.getValue(it).size }
    val reserved = names.getValue(largest)
    val seen = HashSet<Int>()
    return records.any { record ->
        record != largest && names.getValue(record).any { it in reserved || !seen.add(it) }
    }
}

private fun filePath(data: ProfileDataset, head: Int): List<Int>? {
    val path = ArrayList<Int>()
    val seen = HashSet<Int>()
    var node = head
    while (data.iri(node) != RDF_NS + "nil") {
        if (!data.isBlank(node) || data.incomingCount(node) != 1 || !seen.add(node)) return null
        path.add(data.objects(node, RDF_NS + "first").singleOrNull() ?: return null)
        node = data.objects(node, RDF_NS + "rest").singleOrNull() ?: return null
    }
    return path
}

private fun fileRange(data: ProfileDataset, property: String, obj: Int): Boolean =
    when (property) {
        "path" -> data.isBlank(obj) || data.iri(obj) == RDF_NS + "nil"
        "kind" -> data.iri(obj) in fileKinds.map { FILES_NS + it }
        "permission" -> data.iri(obj) in permissions.map { FILES_NS + it }
        "ownerId", "groupId", "deviceMajor", "deviceMinor" -> data.value(obj, 2) != null
        "modified" -> data.value(obj, 4) != null
        "hardLinkOf", "extendedAttribute", "archiveRecord" -> data.isNode(obj)
        "recordKey" -> (data.text(obj)?.size ?: 0) > 0
        "attributeValue", "recordValue" -> data.octets(obj) != null
        "ownerName", "groupName", "linkTarget", "attributeName" -> (data.octets(obj)?.size ?: 0) > 0
        else -> throw IllegalArgumentException("unknown file property $property")
    }
