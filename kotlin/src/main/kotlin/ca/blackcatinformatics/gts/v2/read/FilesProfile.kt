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
        val validComponents = path?.all { ref ->
            val bytes = data.octets(ref)
            bytes != null && bytes.isNotEmpty() &&
                !(bytes.size <= 2 && bytes.all { it == 0x2e.toByte() })
        }
        if (path == null) failed[1].add(entry)
        else if (validComponents == false) failed[2].add(entry)
        else paths[entry] = path
        val kind = objects(entry, "kind").singleOrNull()?.let(data::iri)?.takeIf { it.startsWith(FILES_NS) }?.removePrefix(FILES_NS)
        if (kind !in fileKinds || (path?.isEmpty() == true && kind != "Directory")) {
            failed[5].add(entry)
        } else {
            kinds[entry] = checkNotNull(kind)
            val bindings = data.bindings(entry)
            if (if (kind == "RegularFile") bindings.singleOrNull()?.referent !is BlobReference else bindings.isNotEmpty()) failed[6].add(entry)
            if (requiredByKind[kind].orEmpty().any { objects(entry, it).isEmpty() }) failed[7].add(entry)
        }
        if (path != null && validComponents == true) {
            var node = tree
            for (member in path) node = node.children.getOrPut(member) { FilePathNode() }
            node.entries++
            if (kinds[entry] == "Directory") node.directories++
        }
    }
    for ((entry, path) in paths) {
        var node = tree
        for ((index, member) in path.withIndex()) {
            if (index > 0 && node.directories == 0) failed[4].add(entry)
            node = node.children.getValue(member)
        }
        if (node.entries > 1) failed[3].add(entry)
    }
    val owners = recordFields.keys.associateWith { relation ->
        val predicate = fold.terms.lookup(Iri(FILES_NS + relation))
        data.statements.filter { it.predicate == predicate }.groupBy({ it.obj }, { it.subject })
    }
    for ((relation, fields) in recordFields) {
        for ((record, subjects) in owners.getValue(relation)) {
            if (subjects.size > 1) failed[8].add(record)
            if (fields.any { objects(record, it).isEmpty() }) failed[7].add(record)
        }
        for (entry in entries) {
            val seen = HashSet<Int>()
            for (record in objects(entry, relation)) {
                if (objects(record, fields.first()).any { !seen.add(it) }) failed[11].add(entry)
            }
        }
    }
    for (row in data.statements) {
        val pred = data.iri(row.predicate)?.takeIf { it.startsWith(FILES_NS) }?.removePrefix(FILES_NS) ?: continue
        if (pred !in fileProperties) continue
        val subject = row.subject
        if (pred in functionalProperties && objects(subject, pred).size != 1) failed[7].add(subject)
        val recordOwner = recordOwners[pred]
        val correctDomain = when {
            recordOwner != null -> subject in owners.getValue(recordOwner)
            pred in domainKinds -> kinds[subject] in domainKinds.getValue(pred)
            else -> subject in entries
        }
        if (!correctDomain) failed[8].add(subject)
        if (!fileRange(data, pred, row.obj)) failed[9].add(subject)
        if (pred == "hardLinkOf" && kinds[subject] == "HardLink" && kinds[row.obj] != "RegularFile") failed[10].add(subject)
    }
    for (check in 1..11) if (failed[check].isNotEmpty()) output.report(check, count = failed[check].size.toULong())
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
        "recordKey" -> !data.text(obj).isNullOrEmpty()
        "attributeValue", "recordValue" -> data.octets(obj) != null
        "ownerName", "groupName", "linkTarget", "attributeName" -> data.octets(obj)?.isNotEmpty() == true
        else -> throw IllegalArgumentException("unknown file property $property")
    }
