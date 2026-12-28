// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes

/**
 * Read and write the GTS v2 header record (P1 sections 1, 2.4, 2.7 and 4). These functions operate
 * on one header item at a known offset. File framing, generation detection and lineage comparison
 * belong to the file reader.
 */

private const val REGISTRY_VERSION = DEFAULT_READER_REGISTRY
private const val BLAKE3_256 = 1uL
private const val CANONICAL_FORM = 1uL
private const val LAST_PROFILE = 7uL
private const val DIGEST_SIZE = 32

/** A P1 header rejection reason and absolute byte offset; a truncated argument or string reports where it begins. */
class HeaderError(reason: WireReason, offset: Long) : WireError(reason, offset)

data class Lineage(val previousHead: ByteString, val ordinal: ULong)

data class Header(
    val registryVersion: ULong = REGISTRY_VERSION,
    val hashAlgorithm: ULong = BLAKE3_256,
    val profile: ULong? = null,
    val canonical: ULong? = null,
    val lineage: Lineage? = null,
)

data class DecodedHeader(val header: Header, val nextOffset: Long, val identifier: ByteString?)

/** The registry code of an opener field: bounded by `last` up to the reader's registry version, only by 1 above it (P2-57). */
fun openerRegistryCode(decoder: Decoder, registryVersion: ULong, last: ULong, readerRegistry: ULong): ULong =
    if (registryVersion <= readerRegistry) {
        decoder.uint(minimum = 1uL, maximum = last, reason = WireReason.UNREGISTERED_VALUE)
    } else {
        decoder.uint(minimum = 1uL, reason = WireReason.UNREGISTERED_VALUE)
    }

/** The registry version, hash algorithm and optional profile of an opener. */
data class OpenerFields(val registry: ULong, val algorithm: ULong, val profile: ULong?)

private fun decodeOpenerFields(decoder: Decoder, readerRegistry: ULong): OpenerFields {
    val registry = decoder.uint(minimum = 1uL)
    val algorithm = openerRegistryCode(decoder, registry, BLAKE3_256, readerRegistry)
    val profile = decoder.option { decoder.uint(minimum = 1uL, reason = WireReason.UNREGISTERED_VALUE) }
    return OpenerFields(registry, algorithm, profile)
}

fun decodeLineage(decoder: Decoder, digestSize: Int?): Lineage? =
    decoder.option {
        decoder.record(2)
        val head = decoder.byteView(digestSize)
        Lineage(ByteString(head), decoder.uint(minimum = 1uL))
    }

/**
 * Reads one header and returns the next item position and P1 header identifier. A supported hash is
 * evaluated on the original bytes. A registry above `readerRegistry` with an unknown hash returns a
 * header whose identifier is absent.
 */
fun decodeHeader(data: ByteArray, offset: Int = 0): DecodedHeader =
    decodeHeader(WireBytes.of(data), offset.toLong())

fun decodeHeader(data: WireBytes, offset: Long = 0, readerRegistry: ULong = 1uL): DecodedHeader {
    require(offset in 0..data.size) { "header offset is outside the input" }
    val decoder = Decoder(data, offset, ::HeaderError)
    decoder.record(7)
    decoder.uint(minimum = 1uL, maximum = 1uL, reason = WireReason.UNREGISTERED_VALUE)
    decoder.uint(minimum = 2uL, maximum = 2uL)
    val (registryVersion, algorithm, profile) = decodeOpenerFields(decoder, readerRegistry)
    val hasHash = algorithm == BLAKE3_256
    val canonical = decoder.option { openerRegistryCode(decoder, registryVersion, CANONICAL_FORM, readerRegistry) }
    val lineage = decodeLineage(decoder, if (hasHash) DIGEST_SIZE else null)
    val header = Header(registryVersion, algorithm, profile, canonical, lineage)
    var identifier: ByteString? = null
    if (hasHash) {
        val end = decoder.offset
        identifier = ByteString(blake3Derive("gts2 header") { data.forEachChunk(offset, end, it::update) })
    }
    return DecodedHeader(header, decoder.offset, identifier)
}

/** The validated opener fields of a header to write: `profile` and `lineage` are the `option` encodings. */
data class EncodedOpenerFields(
    val registry: ULong,
    val algorithm: ULong,
    val profile: List<Any>,
    val lineage: List<Any>,
)

fun encodeOpenerFields(header: Header, assignedProfileOnly: Boolean = true): EncodedOpenerFields {
    require(header.registryVersion == REGISTRY_VERSION) { "new openers require registry version 3" }
    return openerFields(header, assignedProfileOnly)
}

private fun openerFields(header: Header, assignedProfileOnly: Boolean): EncodedOpenerFields {
    require(header.hashAlgorithm == BLAKE3_256) { "only BLAKE3-256 can be written" }
    val profileCode = header.profile
    require(!assignedProfileOnly || profileCode == null || profileCode in 1uL..LAST_PROFILE) { "profile must be assigned in the profile table" }
    var lineage: List<Any> = listOf(1)
    val held = header.lineage
    if (held != null) {
        require(held.previousHead.bytes.size == DIGEST_SIZE) { "previous_head must be a 32-byte digest" }
        require(held.ordinal >= 1uL) { "lineage ordinal must be a positive uint" }
        lineage = listOf(2, listOf(held.previousHead.bytes, held.ordinal))
    }
    val profile: List<Any> = if (profileCode == null) listOf(1) else listOf(2, profileCode)
    return EncodedOpenerFields(header.registryVersion, header.hashAlgorithm, profile, lineage)
}

/**
 * Encodes a registry 3 header for writing. A caller sets lineage from the preceding
 * segment and sets the canonical claim only when it has produced the corresponding canonical file.
 */
fun encodeHeader(header: Header, assignedProfileOnly: Boolean = true): ByteArray {
    require(header.registryVersion == REGISTRY_VERSION) { "new openers require registry version 3" }
    return headerBytes(header, assignedProfileOnly)
}

internal fun headerBytes(header: Header, assignedProfileOnly: Boolean): ByteArray {
    require(header.registryVersion == REGISTRY_VERSION || header.registryVersion == 1uL) { "invalid canonical registry" }
    val fields = openerFields(header, assignedProfileOnly)
    val canonical = header.canonical
    require(canonical == null || canonical == CANONICAL_FORM) { "unassigned canonical form" }
    return CborOut.encode(
        listOf(
            1,
            2,
            fields.registry,
            fields.algorithm,
            fields.profile,
            if (canonical == null) listOf(1) else listOf(2, canonical),
            fields.lineage,
        ),
    )
}
