// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/** Decode a GTS v2 pack directory and its member bodies (P4 section 4). */

/** The first content violation, relative to the start of the payload. */
class PackError(reason: WireReason, offset: Long) : WireError(reason, offset)

enum class MemberKind(val code: Int) {
    CHUNK(1),
    BLOB(2),
    RECIPE(3),
    VALUE(4),
}

/** A decoded pack member: `totalLength` is the body length for chunks and blobs, `entries` the recipe or value list. */
class PackMember internal constructor(
    val kind: MemberKind,
    val digest: ByteArray,
    internal val media: BlobMedia,
    val totalLength: ULong,
    val body: WireBytes,
    val entries: List<Entry>,
) {
    constructor(kind: MemberKind, digest: ByteArray, mediaType: String?, totalLength: ULong, body: WireBytes, entries: List<Entry>) :
        this(kind, digest, BlobMedia.from(mediaType), totalLength, body, entries)

    val mediaType: String? get() = media.text
}

private class DirectoryEntry(
    val kind: MemberKind,
    val digest: ByteArray,
    internal val media: BlobMedia,
    val bodyLength: ULong,
    val totalLength: ULong,
    val entryCount: ULong,
)

private fun decodeMember(cursor: Decoder, registryVersion: ULong): DirectoryEntry {
    val start = cursor.offset
    val size = cursor.array()
    if (size == 0uL) throw PackError(WireReason.WRONG_LENGTH, start)
    val kind = MemberKind.entries[contentCode(cursor, 4uL, registryVersion).toInt() - 1]
    if (size != 3uL) throw PackError(WireReason.WRONG_LENGTH, start)
    cursor.record(intArrayOf(1, 2, 4, 3)[kind.code - 1])
    val digest = cursor.bytes(32)
    val declaration = kind.code >= MemberKind.RECIPE.code
    val totalLength = if (declaration) cursor.uint() else 0uL
    val mediaType = if (kind == MemberKind.BLOB || kind == MemberKind.RECIPE) BlobMedia(cursor.option { cursor.textView() }) else BlobMedia(null)
    val entryCount = if (declaration) cursor.uint() else 0uL
    val bodyLength = cursor.uint()
    return DirectoryEntry(kind, digest, mediaType, bodyLength, if (declaration) totalLength else bodyLength, entryCount)
}

/**
 * Validates the outer record and each member before returning the pack. Member digests are
 * checked separately so a bad unit does not hide the other members. Throws [PackError] for the
 * first violation.
 */
fun decodePack(payload: WireBytes, memberCount: ULong, unitLength: ULong, registryVersion: ULong = 1uL): List<PackMember> {
    if (memberCount == 0uL) throw PackError(WireReason.OUT_OF_RANGE, 0)
    val cursor = Decoder(payload, 0) { reason, offset -> PackError(reason, offset) }
    cursor.record(2)
    val directory = ArrayList<DirectoryEntry>()
    val length = cursor.array()
    var done = 0uL
    while (done < length) {
        directory.add(decodeMember(cursor, registryVersion))
        done += 1uL
    }
    val bodies = cursor.byteView()
    if (cursor.offset != payload.size) throw PackError(WireReason.WRONG_LENGTH, cursor.offset)
    if (directory.size.toULong() != memberCount) throw PackError(WireReason.INCONSISTENT_COUNTS, 0)
    if (sumOrNull(directory.map { it.bodyLength }) != bodies.size.toULong()) throw PackError(WireReason.INCONSISTENT_COUNTS, 0)
    if (sumOrNull(directory.filter { it.kind.code <= MemberKind.BLOB.code }.map { it.bodyLength }) != unitLength) {
        throw PackError(WireReason.INCONSISTENT_COUNTS, 0)
    }

    val members = ArrayList<PackMember>()
    val bodyStart = cursor.offset - bodies.size
    var offset = 0L
    for (entry in directory) {
        val end = offset + entry.bodyLength.toLong()
        val body = bodies.slice(offset, end)
        var entries: List<Entry> = emptyList()
        if (entry.kind == MemberKind.CHUNK && body.size == 0L) throw PackError(WireReason.OUT_OF_RANGE, bodyStart + offset)
        if (entry.kind.code >= MemberKind.RECIPE.code) {
            try {
                entries =
                    decodeEntries(
                        body,
                        if (entry.kind == MemberKind.RECIPE) RebuildKind.RECIPE else RebuildKind.VALUE,
                        entry.entryCount,
                        entry.totalLength,
                    )
            } catch (error: EntryListError) {
                throw PackError(error.reason, bodyStart + offset + error.offset).also { it.initCause(error) }
            }
        }
        members.add(PackMember(entry.kind, entry.digest, entry.media, entry.totalLength, body, entries))
        offset = end
    }
    return members
}
