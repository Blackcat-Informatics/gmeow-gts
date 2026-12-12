// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** Write a header-led GTS v2 segment with its links and closing items. */

private const val INDEX_FRAME = 15uL

/**
 * Assembles a new segment of unsigned v2 frames. The writer derives wire links, commit counts and
 * roots, and byte offsets. The caller supplies the records and payloads defined by each frame type.
 * Enable `compress` to apply the P7 size threshold with the runtime's encoder. The byte-for-byte
 * reference form requires the encoder defined in P7.
 */
class SegmentWriter(header: Header? = null, collectIndex: Boolean = false, compress: Boolean = false) {
    private val items = ArrayList<ByteArray>()
    private val opener: ByteArray
    private val range: RangeAccumulator
    private var lastIndex: Int? = null
    private val indexClaims: IndexClaims? = if (collectIndex) IndexClaims() else null
    private val compressor: ZstdCompressor? = if (compress) referenceCompressor() else null

    /** The segment head after the frames written so far. */
    var head: ByteArray
        private set

    init {
        val encoded = encodeHeader(header ?: Header())
        val identifier = requireNotNull(decodeHeader(encoded).identifier) { "segment writer requires a supported hash algorithm" }
        items.add(encoded)
        opener = identifier.bytes
        head = opener
        range = RangeAccumulator(opener)
    }

    private fun appendFrame(frameType: ULong, content: List<Any?>, payload: ByteArray): ByteArray {
        val (encoded, identifier) = encodeFrame(head, frameType, content, payload, compressor)
        if (frameType != PARITY) {
            indexClaims?.add(frameType, content, payload)
            range.append(identifier)
            head = identifier
        }
        if (frameType == INDEX_FRAME) lastIndex = items.size
        items.add(encoded)
        return identifier
    }

    /** Appends an envelope using this segment's predecessor and returns its ID; throws [IllegalArgumentException] for a commit. */
    fun append(frameType: ULong, content: List<Any?>, payload: ByteArray): ByteArray {
        require(frameType != COMMIT) { "use commit to append a commit frame" }
        return appendFrame(frameType, content, payload)
    }

    /** Appends a commit over the opener and all preceding ordinary frames. */
    fun commit(): ByteArray {
        val root = range.root()
        return appendFrame(COMMIT, listOf(root.count - 1uL, root.digest), ByteArray(0))
    }

    /**
     * Appends a P5 index for this prefix with statistics from its folded content. Throws
     * [IllegalArgumentException] unless the writer was constructed to collect the index.
     */
    fun appendIndex(statistics: IndexStatistics, contentDigest: ByteArray?): ByteArray {
        val claims = requireNotNull(indexClaims) { "set collect_index when constructing the segment writer" }
        val root = range.root()
        val payload = claims.payload(statistics, root.digest, contentDigest)
        return appendFrame(INDEX_FRAME, listOf(root.count - 1uL, head), payload)
    }

    /**
     * Materializes a segment snapshot with optional parity and closing items. Enable parity when
     * writing a new segment or rewriting a whole segment. For a persisted append, preserve the
     * existing parity frames.
     */
    fun toBytes(offsets: Boolean = false, locator: Boolean = false, parity: Boolean = false): ByteArray {
        require(!(locator && lastIndex == null)) { "a locator requires an index frame" }
        val placed = if (parity) placeParity(items, opener, lastIndex) else PlacedParity(items, lastIndex)
        val closing = ArrayList<ByteArray>()
        if (offsets) closing.add(encodeOffsets(placed.items.map { it.size.toULong() }))
        if (locator) {
            val index = requireNotNull(placed.indexPosition)
            val distance = placed.items.drop(index).sumOf { it.size.toLong() } + closing.sumOf { it.size.toLong() }
            closing.add(encodeLocator(distance.toULong()))
        }
        val out = java.io.ByteArrayOutputStream()
        for (item in placed.items) out.write(item)
        for (item in closing) out.write(item)
        return out.toByteArray()
    }
}
