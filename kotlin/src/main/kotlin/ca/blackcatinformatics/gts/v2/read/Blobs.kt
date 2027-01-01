// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes

/** Collect folded blobs, units and values (P4 sections 3 to 6). */

/** The name of a blob: its hash algorithm and digest. */
data class BlobName(val algorithm: ULong, val digest: ByteString)

enum class BlobState {
    COMPLETE,
    INCOMPLETE,
    UNCHECKED,
    EXTERNAL,
    ;

    val text: String get() = name.lowercase()
}

/** The content of a blob frame: one member, the members of a pack, or an external declaration. */
sealed interface BlobContent

/** The member of a chunk, blob, recipe or value frame. */
class MemberContent(val member: PackMember) : BlobContent

/** The members of a pack frame. */
class PackContent(val members: List<PackMember>) : BlobContent

/**
 * Interprets P4 content after the envelope, link and payload checks pass. Throws [ContentError],
 * [UnknownContentCode], [PackError] or [EntryListError] for the first violation, and
 * [IllegalArgumentException] for a frame outside the blob part.
 */
fun decodeBlobContent(frame: Frame, decoded: WireBytes, newer: Boolean = false): BlobContent =
    decodeBlobContent(frame.frameType, frame.content.view, frame.decodedLength, decoded, newer)

/** Interprets the [content] record and the payload of a blob frame whose whole payload has [decodedLength] bytes. */
internal fun decodeBlobContent(frameType: ULong, content: WireBytes, decodedLength: ULong, decoded: WireBytes, newer: Boolean): BlobContent {
    val decoder = Decoder(content, 0, ::ContentError)
    val memberKind: MemberKind
    when (frameType) {
        12uL -> {
            decoder.record(3)
            decoder.record(2)
            val algorithm = contentCode(decoder, 1uL, newer)
            val name = BlobName(algorithm, ByteString(decoder.bytes(32)))
            val length = decoder.uint()
            return ExternalBlob(name, length, BlobMedia(decoder.option { decoder.textView() }))
        }
        13uL -> {
            decoder.record(2)
            val memberCount = decoder.uint()
            val unitLength = decoder.uint()
            return PackContent(decodePack(decoded, memberCount, unitLength, newer))
        }
        8uL, 9uL, 10uL, 11uL -> memberKind = MemberKind.entries[(frameType - 8uL).toInt()]
        else -> throw IllegalArgumentException("frame is outside the blob part")
    }

    decoder.record(intArrayOf(1, 2, 4, 3)[memberKind.code - 1])
    val digest = decoder.bytes(32)
    val isRebuild = memberKind.code >= MemberKind.RECIPE.code
    val length = if (isRebuild) decoder.uint() else decodedLength
    val media =
        if (memberKind == MemberKind.BLOB || memberKind == MemberKind.RECIPE) BlobMedia(decoder.option { decoder.textView() }) else BlobMedia(null)
    var entries: List<Entry> = emptyList()
    if (isRebuild) {
        val entryCount = decoder.uint()
        entries = decodeEntries(decoded, if (memberKind == MemberKind.RECIPE) RebuildKind.RECIPE else RebuildKind.VALUE, entryCount, length)
    }
    return MemberContent(PackMember(memberKind, digest, media, length, decoded, entries))
}

data class BlobLocation(val segment: Int, val position: Int, val member: Int? = null)

enum class BlobFindingCode {
    DAMAGED_FRAME,
    MISSING_DEPENDENCY,
    EXCEEDS_CAPACITY,
    UNREFERENCED_UNIT,
    SEAL_SCOPE_VIOLATED,
    ;

    val text: String get() = name.lowercase()
}

enum class BlobReason {
    PAYLOAD_DIGEST,
    CHUNK,
    BLOB_LENGTH,
    BLOB_DIGEST,
    TOTAL_REBUILT,
    ;

    val text: String get() = name.lowercase()
}

data class BlobFinding(
    val location: BlobLocation,
    val code: BlobFindingCode,
    val reason: BlobReason? = null,
    val count: ULong? = null,
)

/**
 * Returns the first clear frame of each position that names a sealed-only unit. A unit is held
 * where a chunk or blob member sits. A unit held only by sealed frames is named by a clear recipe,
 * value or pack member, in the order of the records.
 */
private fun sealScopeViolations(records: List<Pair<BlobLocation, Any>>, sealedPositions: Set<Int>): List<BlobLocation> {
    val heldClear = HashSet<ByteString>()
    val heldSealed = HashSet<ByteString>()
    for ((location, record) in records) {
        if (record !is PackMember || record.kind.code > MemberKind.BLOB.code) continue
        if (location.position in sealedPositions) heldSealed.add(ByteString(record.digest)) else heldClear.add(ByteString(record.digest))
    }
    val sealedOnly = heldSealed - heldClear
    val violations = ArrayList<BlobLocation>()
    val seen = HashSet<Int>()
    for ((location, record) in records) {
        if (record !is PackMember || location.position in sealedPositions) continue
        if (record.kind.code <= MemberKind.BLOB.code || location.position in seen) continue
        if (record.entries.any { ByteString(it.digest) in sealedOnly }) {
            seen.add(location.position)
            violations.add(location)
        }
    }
    return violations
}

class BlobSegment(
    val declarations: List<BlobDeclaration>,
    val rebuilds: List<Pair<BlobLocation, RebuildResult>>,
    val findings: List<BlobFinding>,
)

class ValueSelection(val declared: Boolean, val rebuilt: VerifiedRebuild?, val refused: Boolean = false)

private fun precedes(segment: Int, position: Int, bound: Pair<Int, Int>): Boolean =
    segment < bound.first || (segment == bound.first && position < bound.second)

/** Reuses projected value outcomes across the terms of one graph state. */
class StateValueScope(val firstSegment: Int, val commit: Pair<Int, Int>) {
    /** The first refused declaration of each value in this state, kept once computed. */
    val firstRefused: HashMap<ValueReference, BlobLocation?> = HashMap()
}

private class ValueCandidate(val location: BlobLocation, val outcome: RebuildResult)

private class ValueCandidates {
    val declared = ArrayList<ValueCandidate>()
    val verified = ArrayList<ValueCandidate>()
    val refused = ArrayList<ValueCandidate>()

    fun add(location: BlobLocation, outcome: RebuildResult) {
        val candidate = ValueCandidate(location, outcome)
        appendFirst(declared, candidate)
        if (outcome is VerifiedRebuild) {
            appendFirst(verified, candidate)
        } else if (outcome is RefusedRebuild) {
            refused.add(candidate)
        }
    }

    private fun appendFirst(candidates: MutableList<ValueCandidate>, candidate: ValueCandidate) {
        if (candidates.isEmpty() || candidates.last().location.segment != candidate.location.segment) candidates.add(candidate)
    }

    companion object {
        fun bisectLeft(candidates: List<ValueCandidate>, segment: Int): Int {
            var low = 0
            var high = candidates.size
            while (low < high) {
                val middle = (low + high) ushr 1
                if (candidates[middle].location.segment < segment) low = middle + 1 else high = middle
            }
            return low
        }

        fun before(candidates: List<ValueCandidate>, firstSegment: Int, boundary: Pair<Int, Int>): ValueCandidate? {
            val index = bisectLeft(candidates, firstSegment)
            if (index == candidates.size) return null
            val candidate = candidates[index]
            val where = candidate.location
            return if (precedes(where.segment, where.position, boundary)) candidate else null
        }
    }
}

private fun rebuildState(location: BlobLocation, outcome: RebuildResult, findings: MutableList<BlobFinding>): BlobState {
    when (outcome) {
        is RefusedRebuild -> {
            findings.add(BlobFinding(location, BlobFindingCode.EXCEEDS_CAPACITY, BlobReason.TOTAL_REBUILT, outcome.count))
            return BlobState.UNCHECKED
        }
        is IncompleteRebuild -> {
            val code = if (outcome.reason == RebuildFailure.CHUNK) BlobFindingCode.MISSING_DEPENDENCY else BlobFindingCode.DAMAGED_FRAME
            findings.add(BlobFinding(location, code, BlobReason.valueOf(outcome.reason.name)))
            return BlobState.INCOMPLETE
        }
        is UncheckedRebuild -> return BlobState.UNCHECKED
        is VerifiedRebuild -> return BlobState.COMPLETE
    }
}

/** Collects P4 data with one rebuild budget over all segments of a read. */
class BlobRead(rebuiltBytesPerRead: ULong, private val whole: Boolean = true) {
    /** Whether the read is a `forward` read, which rebuilds nothing (P7 3.7, R14). */
    val forward: Boolean get() = !whole
    private val budget = RebuildBudget(rebuiltBytesPerRead, whole)
    val rebuiltBytes: ULong get() = budget.total

    /** Sets the limit of an honoured `hostile` mark over the declarations of the scope being read, or null outside one (P7 2.1). */
    fun scope(limit: ULong?) {
        budget.scope = limit?.let { RebuildBudget(it, whole) }
    }
    private val values = HashMap<ValueReference, ValueCandidates>()
    private val refusedUnits = HashMap<BlobLocation, Pair<UnitIndex, List<Entry>>>()
    private val stateUnitEnd = HashMap<BlobLocation, Int?>()

    private fun refusedInState(location: BlobLocation, commit: Pair<Int, Int>): Boolean {
        if (!stateUnitEnd.containsKey(location)) {
            val (units, entries) = refusedUnits.getValue(location)
            var end = 0
            for (entry in entries) {
                val position = units.firstPosition(entry.digest)
                if (position == null) {
                    stateUnitEnd[location] = null
                    return false
                }
                end = maxOf(end, position)
            }
            stateUnitEnd[location] = end
        }
        val lastUnit = stateUnitEnd[location]
        return lastUnit != null && precedes(location.segment, lastUnit, commit)
    }

    /** Projects an included blob declaration onto a committed prefix. */
    fun stateDeclaration(declaration: BlobDeclaration, commit: Pair<Int, Int>): BlobDeclaration {
        val location = declaration.location
        if (location in refusedUnits && !refusedInState(location, commit)) return declaration.copy(state = BlobState.INCOMPLETE)
        return declaration
    }

    private fun firstStateRefusal(candidates: ValueCandidates, state: StateValueScope): BlobLocation? {
        var index = ValueCandidates.bisectLeft(candidates.refused, state.firstSegment)
        while (index < candidates.refused.size) {
            val location = candidates.refused[index].location
            if (!precedes(location.segment, location.position, state.commit)) break
            if (refusedInState(location, state.commit)) return location
            index += 1
        }
        return null
    }

    /**
     * Selects an already rebuilt value in the requested segment run. Reports whether any candidate
     * was declared and whether any of their rebuilds was refused. In a graph state a refusal with
     * missing units becomes incomplete. The first eligible segment defaults to the start of the file.
     */
    fun valueBefore(
        reference: ValueReference,
        segment: Int,
        position: Int,
        firstSegment: Int = 0,
        state: StateValueScope? = null,
    ): ValueSelection {
        val candidates = values[reference] ?: return ValueSelection(false, null)
        val before = segment to position
        val first = state?.firstSegment ?: firstSegment
        val declared = ValueCandidates.before(candidates.declared, first, before)
        val verified = ValueCandidates.before(candidates.verified, first, before)
        val rebuilt = verified?.outcome as VerifiedRebuild?
        val refused: Boolean
        if (state == null) {
            refused = ValueCandidates.before(candidates.refused, first, before) != null
        } else {
            if (!state.firstRefused.containsKey(reference)) state.firstRefused[reference] = firstStateRefusal(candidates, state)
            val firstRefused = state.firstRefused[reference]
            refused = firstRefused != null && precedes(firstRefused.segment, firstRefused.position, before)
        }
        return ValueSelection(declared != null, rebuilt, refused)
    }

    /**
     * Collects folded P4 frames in item order, processing segments in file order. [sealedPositions]
     * are the positions of the sealed frames that opened in the segment. A clear recipe, value or
     * pack member that names a unit held only in a sealed pack gets `seal_scope_violated` once for
     * its frame (P8 8.2, P8-42); the fold itself is unchanged.
     */
    fun foldSegment(
        segment: Int,
        frames: Iterable<Pair<Int, BlobContent>>,
        algorithm: ULong = 1uL,
        sealedPositions: Set<Int> = emptySet(),
    ): BlobSegment {
        val units = UnitIndex()
        val chunks = ArrayList<Pair<ByteString, BlobLocation>>()
        val referenced = HashSet<ByteString>()
        val declarations = ArrayList<BlobDeclaration>()
        val rebuilds = ArrayList<Pair<BlobLocation, RebuildResult>>()
        val findings = ArrayList<BlobFinding>()
        val records = ArrayList<Pair<BlobLocation, Any>>()
        for ((position, content) in frames) {
            when (content) {
                is PackContent -> content.members.forEachIndexed { index, member -> records.add(BlobLocation(segment, position, index) to member) }
                is MemberContent -> records.add(BlobLocation(segment, position) to content.member)
                is ExternalBlob -> records.add(BlobLocation(segment, position) to content)
            }
        }

        // Index the segment's units before any rebuild. Their positions limit which declarations
        // can use them, including every member of one pack.
        val verifiedBlobs = HashMap<BlobLocation, WireBytes>()
        for ((location, record) in records) {
            if (record !is PackMember || record.kind.code > MemberKind.BLOB.code) continue
            val verified = units.add(location.position, record.digest, record.body)
            if (!verified) findings.add(BlobFinding(location, BlobFindingCode.DAMAGED_FRAME, BlobReason.PAYLOAD_DIGEST))
            if (record.kind == MemberKind.CHUNK) {
                chunks.add(ByteString(record.digest) to location)
            } else {
                referenced.add(ByteString(record.digest))
                if (verified) verifiedBlobs[location] = record.body
            }
        }

        for ((location, record) in records) {
            if (record is ExternalBlob) {
                declarations.add(BlobDeclaration(location, record.name, record.length, record.media, BlobState.EXTERNAL))
                continue
            }
            val member = record as PackMember
            if (member.kind == MemberKind.CHUNK) continue
            if (member.kind == MemberKind.BLOB) {
                val stored = verifiedBlobs[location]
                declarations.add(
                    BlobDeclaration(
                        location,
                        BlobName(algorithm, ByteString(member.digest)),
                        member.totalLength,
                        member.media,
                        if (stored != null) BlobState.COMPLETE else BlobState.INCOMPLETE,
                        stored?.let { ByteString(it) },
                    ),
                )
                continue
            }
            for (entry in member.entries) referenced.add(ByteString(entry.digest))
            val kind = if (member.kind == MemberKind.RECIPE) RebuildKind.RECIPE else RebuildKind.VALUE
            val outcome = budget.rebuild(units, RebuildDeclaration(location.position, member.digest, member.totalLength, member.entries, kind))
            rebuilds.add(location to outcome)
            if (outcome is RefusedRebuild) refusedUnits[location] = units to member.entries
            val state = rebuildState(location, outcome, findings)
            if (member.kind == MemberKind.RECIPE) {
                declarations.add(
                    BlobDeclaration(
                        location,
                        BlobName(algorithm, ByteString(member.digest)),
                        member.totalLength,
                        member.media,
                        state,
                        rebuilt = outcome as? VerifiedRebuild,
                    ),
                )
            } else {
                values.getOrPut(ValueReference(member.digest, member.totalLength)) { ValueCandidates() }.add(location, outcome)
            }
        }

        for (location in sealScopeViolations(records, sealedPositions)) {
            findings.add(BlobFinding(location, BlobFindingCode.SEAL_SCOPE_VIOLATED))
        }
        if (whole) {
            for ((digest, location) in chunks) {
                if (digest !in referenced) findings.add(BlobFinding(location, BlobFindingCode.UNREFERENCED_UNIT))
            }
        }
        return BlobSegment(declarations, rebuilds, findings)
    }
}

data class BlobEntry(val name: BlobName, val length: ULong, val mediaTypes: List<String>, val state: BlobState) {
    internal val mediaKeys: List<ByteKey> get() = (mediaTypes as? BlobMediaList)?.keys ?: mediaTypes.map { ByteKey(it.encodeToByteArray()) }
    val present: Boolean get() = state != BlobState.EXTERNAL

    override fun equals(other: Any?): Boolean = other is BlobEntry && name == other.name &&
        length == other.length && state == other.state && mediaKeys == other.mediaKeys

    override fun hashCode(): Int = listOf(name, length, mediaKeys, state).hashCode()

}

class BlobSet(val entries: List<BlobEntry>, val lengthConflicts: List<BlobLocation>)

/** Computes deterministic blob entries and the locations of length conflicts. */
fun blobSet(declarations: Iterable<BlobDeclaration>): BlobSet {
    val byName = LinkedHashMap<BlobName, MutableList<BlobDeclaration>>()
    for (declaration in declarations) byName.getOrPut(declaration.name) { ArrayList() }.add(declaration)
    val entries = ArrayList<BlobEntry>()
    val conflicts = ArrayList<BlobLocation>()
    val names = byName.keys.sortedWith { left, right ->
        compareByteArrays(CborOut.encode(listOf(left.algorithm, left.digest.bytes)), CborOut.encode(listOf(right.algorithm, right.digest.bytes)))
    }
    for (name in names) {
        val group = byName.getValue(name)
        val shortest = group.minOf { it.length }
        for (declaration in group) if (declaration.length != shortest) conflicts.add(declaration.location)
        val media = group.mapNotNull { it.media.key }.distinct().sortedWith(MEDIA_ORDER)
        val states = group.map { it.state }.toSet()
        val state =
            when {
                BlobState.COMPLETE in states -> BlobState.COMPLETE
                BlobState.UNCHECKED in states -> BlobState.UNCHECKED
                BlobState.INCOMPLETE in states -> BlobState.INCOMPLETE
                else -> BlobState.EXTERNAL
            }
        entries.add(BlobEntry(name, shortest, BlobMediaList(media), state))
    }
    return BlobSet(entries, conflicts)
}
