// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import java.io.ByteArrayOutputStream

/** Canonical value packs, blob packs, and external declarations of P4. */

private const val PACK_BYTES = 1 shl 24
private const val PACK_FRAME = 13uL
private const val EXTERNAL_FRAME = 12uL

/** A media option as the canonical blob region writes it: `[1]` or `[2, text]`. */
private typealias Media = List<Any>

private class PackEntry(val kind: MemberKind, val content: List<Any>, val body: ByteArray)

private class ChunkUnit(val digest: ByteString, val body: WireBytes)

private class PlannedBlob(val entry: BlobEntry, val units: List<ChunkUnit>, val media: List<Media>)

private fun unitsOf(data: WireBytes): List<ChunkUnit> = chunkViews(data).map { ChunkUnit(ByteString(unitDigest(it)), it) }.toList()

private fun entriesOf(units: List<ChunkUnit>): ByteArray = CborOut.encode(units.map { listOf(it.digest.bytes, it.body.size) })

private fun packOf(members: List<PackEntry>): EncodedFrame {
    val unitLength = members.filter { it.kind.code <= MemberKind.BLOB.code }.sumOf { it.body.size.toLong() }
    val directory = members.map { listOf(it.kind.code, it.content, it.body.size) }
    val bodies = ByteArrayOutputStream()
    for (member in members) bodies.write(member.body)
    return EncodedFrame(PACK_FRAME, listOf(members.size, unitLength), CborOut.encode(listOf(directory, bodies.toByteArray())))
}

private fun packsOf(members: Sequence<PackEntry>): Sequence<EncodedFrame> =
    sequence {
        var batch = ArrayList<PackEntry>()
        var used = 0
        for (member in members) {
            val length = member.body.size
            if (batch.isNotEmpty() && used + length > PACK_BYTES) {
                yield(packOf(batch))
                batch = ArrayList()
                used = 0
            }
            batch.add(member)
            used += length
        }
        if (batch.isNotEmpty()) yield(packOf(batch))
    }

private fun valueMembers(values: List<Pair<ByteArray, WireBytes>>): Sequence<PackEntry> =
    sequence {
        val emitted = HashSet<ByteString>()
        for ((digest, data) in values) {
            val units = unitsOf(data)
            for (unit in units) {
                if (emitted.add(unit.digest)) yield(PackEntry(MemberKind.CHUNK, listOf(unit.digest.bytes), unit.body.toByteArray()))
            }
            yield(PackEntry(MemberKind.VALUE, listOf(digest, data.size, units.size), entriesOf(units)))
        }
    }

private fun blobMembers(blobs: List<PlannedBlob>): Sequence<PackEntry> =
    sequence {
        val live = blobs.filter { it.entry.present }
        val single = HashMap<ByteString, Media>()
        for (blob in live) if (blob.units.size == 1) single[blob.entry.name.digest] = blob.media[0]
        val emitted = HashSet<ByteString>()
        for (blob in live) {
            for (unit in blob.units) {
                if (!emitted.add(unit.digest)) continue
                val media = single[unit.digest]
                if (media != null) {
                    yield(PackEntry(MemberKind.BLOB, listOf(unit.digest.bytes, media), unit.body.toByteArray()))
                } else {
                    yield(PackEntry(MemberKind.CHUNK, listOf(unit.digest.bytes), unit.body.toByteArray()))
                }
            }
            if (blob.units.size > 1) {
                yield(
                    PackEntry(
                        MemberKind.RECIPE,
                        listOf(blob.entry.name.digest.bytes, blob.entry.length, blob.media[0], blob.units.size),
                        entriesOf(blob.units),
                    ),
                )
            }
        }
    }

private fun planBlobs(blobs: BlobSet, verified: Map<BlobName, WireBytes>): List<PlannedBlob> {
    val plans = ArrayList<PlannedBlob>()
    val entries = blobs.entries.sortedWith { left, right -> compareByteArrays(blobKey(left.name), blobKey(right.name)) }
    for (entry in entries) {
        val media: List<Media> =
            entry.mediaTypes.sortedWith { left, right -> compareByteArrays(CborOut.encode(left), CborOut.encode(right)) }
                .map { listOf(2, it) }
                .ifEmpty { listOf(listOf(1)) }
        var units: List<ChunkUnit> = emptyList()
        if (entry.present) {
            val data = requireNotNull(verified[entry.name]) { "canonical blob region requires bytes for every present blob" }
            require(data.size.toULong() == entry.length && BlobName(1uL, ByteString(unitDigest(data))) == entry.name) {
                "present blob bytes do not match its length and digest"
            }
            units = unitsOf(data).ifEmpty { listOf(ChunkUnit(entry.name.digest, WireBytes.of(byteArrayOf()))) }
        }
        plans.add(PlannedBlob(entry, units, media))
    }
    return plans
}

private fun blobKey(name: BlobName): ByteArray = CborOut.encode(listOf(name.algorithm, name.digest.bytes))

/** Yields the packs of the canonical value region. */
fun canonicalValueFrames(valueOctets: Iterable<WireBytes>): Sequence<EncodedFrame> {
    val distinct = LinkedHashMap<ByteString, WireBytes>()
    for (data in valueOctets) distinct[ByteString(data)] = data
    val values = distinct.values.map { unitDigest(it) to it }.sortedWith { left, right -> compareByteArrays(left.first, right.first) }
    require(values.none { it.second.size == 0L }) { "canonical value octets must be non-empty" }
    return packsOf(valueMembers(values))
}

private fun blobFramesOf(plans: List<PlannedBlob>): Sequence<EncodedFrame> =
    sequence {
        yieldAll(packsOf(blobMembers(plans)))
        for (blob in plans) {
            val media = if (blob.entry.present) blob.media.drop(1) else blob.media
            for (option in media) {
                yield(EncodedFrame(EXTERNAL_FRAME, listOf(listOf(blob.entry.name.algorithm, blob.entry.name.digest.bytes), blob.entry.length, option), ByteArray(0)))
            }
        }
    }

/** Yields the packs and external frames of the canonical blob region. */
fun canonicalBlobFrames(blobs: BlobSet, verified: Map<BlobName, WireBytes>): Sequence<EncodedFrame> = blobFramesOf(planBlobs(blobs, verified))

/** Yields the canonical value region, blob region, and external frames. */
fun canonicalBinaryFrames(valueOctets: Iterable<WireBytes>, blobs: BlobSet, verified: Map<BlobName, WireBytes>): Sequence<EncodedFrame> =
    sequence {
        val valueFrames = canonicalValueFrames(valueOctets)
        val blobFrames = canonicalBlobFrames(blobs, verified)
        yieldAll(valueFrames)
        yieldAll(blobFrames)
    }
