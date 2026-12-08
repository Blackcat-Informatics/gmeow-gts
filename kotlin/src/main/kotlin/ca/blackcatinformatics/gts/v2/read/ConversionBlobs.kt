// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString

/** Collect and project first-generation blob declarations under P9. */

private val BLOB_FIELDS = setOf("digest", "mt", "rep")

/** A blob digest of the source: 32 bytes, or a digest text that the file may resolve to bytes. */
sealed interface BlobDigest

class DigestBytes(val bytes: ByteArray) : BlobDigest {
    override fun equals(other: Any?): Boolean = other is DigestBytes && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()
}

data class DigestText(val text: String) : BlobDigest

/** One of the P9 item rules (6, 8, 9, 14) triggered by a source blob field. */
class BlobSourceError(val rule: Int, val location: BlobLocation, detail: String) : RuntimeException(detail) {
    /** Orders failures by segment, position and rule. */
    fun precedes(other: BlobSourceError): Boolean =
        compareValuesBy(this, other, { it.location.segment }, { it.location.position }, { it.rule }) < 0
}

private class Declaration(val digest: BlobDigest, val body: ByteArray?, val pub: MapValue, val location: BlobLocation)

data class BlobImage(val node: Int?, val reference: BlobReference?)

data class BlobOccurrence(val digest: BlobDigest, val image: BlobImage)

class ConvertedBlobs(
    val declarations: List<BlobDeclaration>,
    val bindings: Set<ResolvedBinding>,
    val images: Map<BlobDigest, BlobImage>,
    val frames: Map<RecordLocation, List<BlobOccurrence>>,
)

private fun digestText(value: ByteArray): String = "blake3:" + value.joinToString("") { "%02x".format(it) }

private fun matches(value: Value?, digest: ByteArray): Boolean =
    (value is BytesValue && value.bytes.contentEquals(digest)) || (value is TextValue && value.text == digestText(digest))

private fun earlier(stop: BlobSourceError?, other: BlobSourceError): BlobSourceError =
    if (stop == null || other.precedes(stop)) other else stop

private fun invalidPubText(key: Value, value: Value): Boolean {
    if (key is TextValue && key.text == "digest") return false
    if (key is TextValue && (key.text == "mt" || key.text == "rep")) return value is InvalidText
    return containsInvalidText(key) || containsInvalidText(value)
}

private fun mergePub(group: List<Declaration>, initial: BlobSourceError?): Pair<MapValue, BlobSourceError?> {
    var stop = initial
    val byKey = java.util.TreeMap<ByteArray, Pair<Pair<Value, Value>, BlobLocation>>(::compareBytes)
    for (item in group) {
        for ((key, value) in item.pub.entries) byKey[encodeLegacyValue(key)] = (key to value) to item.location
    }
    val entries = ArrayList<Pair<Value, Value>>()
    for ((pair, location) in byKey.values) {
        entries.add(pair)
        if (invalidPubText(pair.first, pair.second)) {
            stop = earlier(stop, BlobSourceError(9, location, "source blob pub contains invalid UTF-8"))
        }
    }
    return MapValue(entries) to stop
}

private fun textFields(value: Value): Map<String, Value> {
    val result = LinkedHashMap<String, Value>()
    if (value is MapValue) for ((key, field) in value.entries) if (key is TextValue) result[key.text] = field
    return result
}

private fun blobText(fields: Map<String, Value>, key: String): String? {
    val value = fields[key] ?: return null
    check(value is TextValue) { "source blob $key must be text" }
    return value.text
}

private class MergedBlob(val digest: BlobDigest, val pub: MapValue, val held: Declaration?)

/** Resolves the file's digest texts only after all its digests are held. */
class ConversionBlobs {
    private val declarations = ArrayList<Declaration>()
    private val held = HashMap<String, ByteArray>()
    private var stop: BlobSourceError? = null

    private fun note(rule: Int, location: BlobLocation, detail: String) {
        stop = earlier(stop, BlobSourceError(rule, location, detail))
    }

    /** A failure established without relying on the merged metadata. */
    val itemFailure: BlobSourceError? get() = stop

    /** Remembers a stored frame identifier or a digest in a digest position. */
    fun holdDigest(value: Value?) {
        if (value is BytesValue && value.bytes.size == 32) held[digestText(value.bytes)] = value.bytes
    }

    /** Resolves a digest position against all digests held by the source. */
    fun resolveDigest(value: BlobDigest): BlobDigest {
        if (value !is DigestText) return value
        val bytes = held[value.text] ?: return value
        return DigestBytes(bytes)
    }

    /** Judges one blob frame and collects its declaration before merging pubs. */
    fun addFrame(frame: MapValue, payload: Value, location: BlobLocation) {
        val fields = textFields(frame)
        val pubField = fields["pub"] ?: MapValue.EMPTY
        val pub = pubField as? MapValue ?: MapValue.EMPTY
        val metadata = textFields(pub).filterKeys { it in BLOB_FIELDS }
        val stored = metadata["digest"]
        holdDigest(stored)
        val body = (payload as? BytesValue)?.bytes
        if (body == null && ("d" in fields || (fields["x"] ?: ListValue.EMPTY) != ListValue.EMPTY)) {
            note(8, location, "source blob payload must be bytes")
            return
        }
        var digest: BlobDigest? = body?.let { DigestBytes(legacyBlake3(it)) }
        if (digest is DigestBytes) {
            if ("digest" in metadata && !matches(stored, digest.bytes)) {
                note(6, location, "source blob digest does not match its bytes")
            }
        } else if (stored is TextValue || (stored is BytesValue && stored.bytes.size == 32)) {
            digest = if (stored is TextValue) DigestText(stored.text) else DigestBytes((stored as BytesValue).bytes)
        } else {
            if (stored is InvalidText || pub.entries.any { (key, value) -> invalidPubText(key, value) }) {
                note(9, location, "source blob pub contains invalid UTF-8")
            }
            note(14, location, "external source blob requires a digest")
        }

        if (frameValues("blob", frame, payload).any { (_, value) -> containsInvalidText(value) }) {
            note(9, location, "source blob frame contains invalid UTF-8")
        }
        if (pubField !is MapValue) note(14, location, "source blob pub must be a map")
        for (key in listOf("mt", "rep")) {
            val value = metadata[key]
            if (value != null && value !is TextValue && value !is InvalidText) note(14, location, "source blob $key must be text")
        }
        if (digest != null) add(digest, body, pub, location)
    }

    /** Collects snapshot blobs and judges all entries at the same item. */
    fun addSnapshot(payload: Value, location: BlobLocation) {
        if (payload !is MapValue) {
            note(8, location, "source snapshot payload must be a map")
            return
        }
        val blobs = textFields(payload)["blobs"] ?: MapValue.EMPTY
        if (blobs !is MapValue) {
            note(8, location, "source snapshot blobs must be a map")
            return
        }
        for ((index, entry) in blobs.entries.withIndex()) {
            val (key, body) = entry
            holdDigest(key)
            if (body is BytesValue) {
                val digest = legacyBlake3(body.bytes)
                if (!matches(key, digest)) note(6, location, "snapshot blob digest does not match its bytes")
                add(DigestBytes(digest), body.bytes, MapValue.EMPTY, BlobLocation(location.segment, location.position, index))
            } else {
                note(14, location, "snapshot blob entry must hold bytes")
            }
        }
    }

    private fun add(digest: BlobDigest, body: ByteArray?, pub: MapValue, location: BlobLocation) {
        if (digest is DigestBytes) holdDigest(BytesValue(digest.bytes))
        declarations.add(Declaration(digest, body, pub, location))
    }

    /**
     * Merges declarations and adds their RDF and v2 blob bindings. Throws the earliest
     * [BlobSourceError] when any declaration or merged pub fails a rule.
     */
    fun project(graph: ConversionGraph): ConvertedBlobs {
        val groups = LinkedHashMap<BlobDigest, MutableList<Declaration>>()
        for (declaration in declarations) groups.getOrPut(resolveDigest(declaration.digest)) { ArrayList() }.add(declaration)

        val declared = ArrayList<BlobDeclaration>()
        val bindings = LinkedHashSet<ResolvedBinding>()
        val images = LinkedHashMap<BlobDigest, BlobImage>()
        val frames = LinkedHashMap<RecordLocation, MutableList<BlobOccurrence>>()
        var failure = stop
        val merged = ArrayList<MergedBlob>()
        for ((digest, group) in groups) {
            val (pub, next) = mergePub(group, failure)
            failure = next
            merged.add(MergedBlob(digest, pub, group.firstOrNull { it.body != null }))
        }
        if (failure != null) throw failure

        for (blob in merged) {
            val digest = blob.digest
            val pub = blob.pub
            val heldBody = blob.held
            val fields = textFields(pub)
            val mediaType = blobText(fields, "mt")
            val representation = blobText(fields, "rep")
            val extra = extensions(pub, BLOB_FIELDS)
            var node: Int? = null
            var reference: BlobReference? = null
            if (heldBody == null) {
                node = graph.addBlob(digest, mediaType, representation, extra, true)
            } else {
                val body = checkNotNull(heldBody.body)
                val name = BlobName(1uL, ByteString(unitDigest(body)))
                reference = BlobReference(name.algorithm, name.digest)
                declared.add(BlobDeclaration(heldBody.location, name, body.size.toULong(), mediaType, BlobState.COMPLETE, ByteString(body)))
                if (representation != null || extra.entries.isNotEmpty()) {
                    node = graph.addBlob(digest, null, representation, extra, false)
                    bindings.add(ResolvedBinding(TermRef(node), reference))
                }
            }
            images[digest] = BlobImage(node, reference)
            for (item in groups.getValue(digest)) {
                val location = RecordLocation(item.location.segment, item.location.position)
                frames.getOrPut(location) { ArrayList() }
                    .add(BlobOccurrence(digest, BlobImage(node, if (item.body != null) reference else null)))
            }
        }
        return ConvertedBlobs(declared, bindings, images, frames)
    }
}
