// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes

/** P4 orders deterministic text encodings by their length head and then their UTF-8 bytes. */
internal val MEDIA_ORDER: Comparator<ByteKey> = compareBy<ByteKey> { it.size }.thenBy { it }

/** A P4 CBOR media option. Only the ordinary list accessor asks for a native string. */
internal class BlobMedia(val key: ByteKey?) : AbstractList<Any>() {
    val text: String? get() = key?.bytes?.decodeToString()
    override val size: Int get() = if (key == null) 1 else 2

    override fun get(index: Int): Any =
        when {
            index == 0 -> size
            index == 1 && key != null -> requireNotNull(text)
            else -> throw IndexOutOfBoundsException("media option index: $index")
        }

    companion object {
        fun from(text: String?): BlobMedia = BlobMedia(text?.let { ByteKey(it.encodeToByteArray()) })
    }
}

/** The public string-list view of a folded set of distinct media types. */
internal class BlobMediaList(val keys: List<ByteKey>) : AbstractList<String>() {
    override val size: Int get() = keys.size
    override fun get(index: Int): String = keys[index].bytes.decodeToString()
}

class ExternalBlob internal constructor(val name: BlobName, val length: ULong, internal val media: BlobMedia) : BlobContent {
    constructor(name: BlobName, length: ULong, mediaType: String?) : this(name, length, BlobMedia.from(mediaType))
    val mediaType: String? get() = media.text

    operator fun component1(): BlobName = name
    operator fun component2(): ULong = length
    operator fun component3(): String? = mediaType

    fun copy(name: BlobName = this.name, length: ULong = this.length): ExternalBlob = ExternalBlob(name, length, media)

    fun copy(name: BlobName = this.name, length: ULong = this.length, mediaType: String?): ExternalBlob =
        ExternalBlob(name, length, mediaType)

    override fun equals(other: Any?): Boolean = other is ExternalBlob && name == other.name && length == other.length && media.key == other.media.key
    override fun hashCode(): Int = (name.hashCode() * 31 + length.hashCode()) * 31 + media.key.hashCode()
}

/** A blob, recipe or external declaration. Only verified blob units and recipes carry a stored or rebuilt source. */
// Keep the positional constructor and copy signature of the public declaration record.
@Suppress("LongParameterList")
class BlobDeclaration internal constructor(
    val location: BlobLocation,
    val name: BlobName,
    val length: ULong,
    internal val media: BlobMedia,
    val state: BlobState,
    val stored: ByteString? = null,
    val rebuilt: VerifiedRebuild? = null,
) {
    constructor(location: BlobLocation, name: BlobName, length: ULong, mediaType: String?, state: BlobState, stored: ByteString? = null, rebuilt: VerifiedRebuild? = null) :
        this(location, name, length, BlobMedia.from(mediaType), state, stored, rebuilt)

    val mediaType: String? get() = media.text
    fun source(): WireBytes? = rebuilt?.source ?: stored?.view

    operator fun component1(): BlobLocation = location
    operator fun component2(): BlobName = name
    operator fun component3(): ULong = length
    operator fun component4(): String? = mediaType
    operator fun component5(): BlobState = state
    operator fun component6(): ByteString? = stored
    operator fun component7(): VerifiedRebuild? = rebuilt

    fun copy(
        location: BlobLocation = this.location, name: BlobName = this.name, length: ULong = this.length,
        state: BlobState = this.state, stored: ByteString? = this.stored, rebuilt: VerifiedRebuild? = this.rebuilt,
    ): BlobDeclaration = BlobDeclaration(location, name, length, media, state, stored, rebuilt)

    fun copy(
        location: BlobLocation = this.location, name: BlobName = this.name, length: ULong = this.length,
        mediaType: String?, state: BlobState = this.state, stored: ByteString? = this.stored,
        rebuilt: VerifiedRebuild? = this.rebuilt,
    ): BlobDeclaration = BlobDeclaration(location, name, length, mediaType, state, stored, rebuilt)

    override fun equals(other: Any?): Boolean = other is BlobDeclaration && location == other.location && name == other.name &&
        length == other.length && media.key == other.media.key && state == other.state && stored == other.stored && rebuilt == other.rebuilt

    override fun hashCode(): Int = listOf(location, name, length, media.key, state, stored, rebuilt).hashCode()
}
