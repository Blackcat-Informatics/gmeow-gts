// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/** The registry version by which a version 3 reader judges a value (P2-57 to P2-64). */
class RegistryVersionsTest : ProfileReadCorpus() {
    private val blob = "815820" + hex(blake3Derive("gts2 unit") { it.update("a".encodeToByteArray(), 0, 1) })
    private val codec2 = "83020250" + hex(blake3Derive("gts2 stored") { it.update(hex("810261"), 0, 3) }).take(32)
    private val geometry2 = "850200015820" + "00".repeat(32) + "5820" + "00".repeat(32)

    private fun header(version: Int, algorithm: String = "01", canonical: String = "8101", lineage: String = "8101"): ByteArray =
        hex("8701020$version${algorithm}8101$canonical$lineage")

    private val stringIndex = "8600810182015820" + "00".repeat(32) + "010101"
    private val page9 = "86015820" + "00".repeat(32) + "828209400000" + "0009"

    /** A blob and a source index of the binding family over it. */
    private fun indexed(version: Int, payload: ByteArray): ByteArray {
        val first = file(version)
        val blobIdentifier = first.copyOfRange(first.size - 33, first.size - 1)
        return first + frame(blobIdentifier, "181af4f4", "850101010001", payload = payload)
    }

    private fun locator(distance: Int): ByteArray = hex("82061b") + ByteArray(8) { (distance.toLong() shr (8 * (7 - it))).toByte() }

    /** A header of `version`, a role 1 root over an empty inventory, its commit and a locator `skew` bytes too far. */
    private fun publication(version: Int, skew: Int): ByteArray {
        val opener = header(version)
        val start = headerIdentifier(opener)
        // The directory stands 1 byte before the root: [digest, back, encoded_length, decoded_length].
        val root = frame(start, "13f4f4", "80", payload = hex("820183018101845820" + "00".repeat(32) + "010101"))
        val identifier = root.copyOfRange(root.size - 33, root.size - 1)
        val history = RangeAccumulator(start)
        history.append(identifier)
        val commit = encodeFrame(identifier, COMMIT, listOf(1uL, history.root().digest), ByteArray(0)).first
        val close = opener + root + commit
        return close + locator(close.size + skew)
    }

    private fun headerIdentifier(header: ByteArray): ByteArray = blake3Derive("gts2 header") { it.update(header, 0, header.size) }

    /** A frame linked to `predecessor`. `type` is the frame type with its two flags. */
    private fun frame(
        predecessor: ByteArray,
        type: String = "08f5f4",
        content: String = blob,
        storage: String = "8101",
        payload: ByteArray = "a".encodeToByteArray(),
    ): ByteArray {
        // A stored reference (tag 3) stores no payload bytes.
        val stored = if (storage.startsWith("8203")) ByteArray(0) else payload
        val fields = hex(type + content) + CborOut.encode(payload.size) + CborOut.encode(payloadDigest(payload))
        return hex("8b02") + fields + hex(storage) + CborOut.encode(stored) + CborOut.encode(frameIdentifier(predecessor, fields)) + hex("80")
    }

    /** A header and one linked frame. */
    private fun file(
        version: Int,
        type: String = "08f5f4",
        content: String = blob,
        storage: String = "8101",
        payload: ByteArray = "a".encodeToByteArray(),
    ): ByteArray {
        val header = header(version)
        return header + frame(headerIdentifier(header), type, content, storage, payload)
    }

    /** The input that `build` makes around a resync item that states its own offset in the input, and that offset. */
    private fun holdingResync(version: Int, build: (ByteArray) -> ByteArray): Pair<ByteArray, Int> {
        var offset = 0
        while (true) {
            val fields = RESYNC_PATTERN.drop(1).toByteArray() + hex("0${version}0181018101") + CborOut.encode(offset) + hex("810180")
            val data = build(hex("8b") + fields + CborOut.encode(headerIdentifier(hex("8a") + fields)))
            val place = indexOfPattern(WireBytes.of(data), RESYNC_PATTERN, 0, data.size.toLong()).toInt()
            if (place == offset) return data to place
            offset = place
        }
    }

    private fun record(data: ByteArray, capacity: ContentCapacity, reader: Int = 3, run: ReadRun = ReadRun()): List<*> {
        val outcome = readResult(data, capacity, ReadDeclaration(registryVersion = reader), run)
        return Cbor(assertIs<ResultOutcome.Record>(outcome).encoding).value() as List<*>
    }

    private fun segments(data: ByteArray, access: Access, reader: Int = 3): List<List<*>> =
        ((record(data, ContentCapacity(access = access), reader)[6] as List<*>)[1] as List<*>).map { it as List<*> }

    /** The `visible` of the file: its tag and its counts. */
    private fun visible(data: ByteArray, access: Access, limit: ULong? = null): List<Int> {
        val capacity = if (limit == null) ContentCapacity(access = access) else ContentCapacity(access = access, itemsPerRead = limit)
        return ((record(data, capacity)[6] as List<*>)[4] as List<*>).map { (it as ULong).toInt() }
    }

    /** The offset, the length and the first finding code, if any, of each segment. */
    private fun extents(data: ByteArray, access: Access): List<List<Int?>> =
        segments(data, access).map { segment ->
            val finding = (segment[17] as List<*>).firstOrNull() as List<*>?
            listOf(segment[1], segment[2], finding?.get(0)).map { (it as ULong?)?.toInt() }
        }

    /** The code and reason of each finding of the first segment, those of the version and the tail aside. */
    private fun findings(data: ByteArray, access: Access, reader: Int = 3): List<Pair<Int, Int?>> {
        val segment = segments(data, access, reader).first()
        val frames = (segment[16] as List<*>).flatMap { (it as List<*>)[10] as List<*> }
        return ((segment[17] as List<*>) + frames).map { found ->
            val fields = found as List<*>
            (fields[0] as ULong).toInt() to ((fields[1] as List<*>).getOrNull(1) as ULong?)?.toInt()
        }.filter { it.first !in setOf(4, 17, 44) }
    }

    @Test
    fun aValueIsUnknownOnlyAboveTheVersionOfTheReader() {
        val unregistered = 7 to 7
        val wrongType = 7 to 4
        val outOfRange = 7 to 6
        val misplaced = 7 to 8
        val forbidden = 7 to 10
        val wrongLength = 7 to 5
        val unknownCodec = 5 to 1
        val unknownType = 5 to 2
        val critical = 6 to null
        val damaged = 30 to null
        val snapshot = hex("820283030180")
        // The input at a segment version, then the finding at versions 2, 3 and 4.
        val cases: Map<String, Pair<(Int) -> ByteArray, List<Pair<Int, Int?>?>>> =
            mapOf(
                "storage tag" to ({ v: Int -> file(v, storage = "820400") } to listOf(unregistered, unregistered, unknownCodec)),
                "malformed stored reference" to ({ v: Int -> file(v, storage = "83030000") } to listOf(forbidden, wrongLength, wrongLength)),
                "codec" to ({ v: Int -> file(v, storage = codec2) } to listOf(unregistered, unregistered, unknownCodec)),
                "frame type" to ({ v: Int -> file(v, "1863f4f4") } to listOf(unregistered, unregistered, unknownType)),
                "critical frame type" to ({ v: Int -> file(v, "1863f5f4") } to listOf(unregistered, unregistered, critical)),
                "snapshot frame with a storage tag" to
                    ({ v: Int -> file(v, "13f4f4", "80", "820400", snapshot) } to listOf(forbidden, unregistered, unknownCodec)),
                "critical source index frame" to
                    ({ v: Int -> file(v, "181af5f4", "850101010001") } to listOf(forbidden, forbidden, forbidden)),
                "hash algorithm" to ({ v: Int -> header(v, algorithm = "07") } to listOf(unregistered, unregistered, null)),
                "canonical form" to ({ v: Int -> header(v, canonical = "820207") } to listOf(unregistered, unregistered, null)),
                "term order" to
                    ({ v: Int -> file(v, "01f5f4", "8400818201010901", payload = ByteArray(0)) } to listOf(unregistered, unregistered, critical)),
                "item kind" to ({ v: Int -> file(v) + hex("820900") } to listOf(unregistered, unregistered, 5 to 84)),
                "parity geometry" to ({ v: Int -> file(v, "10f4f5", geometry2) } to listOf(damaged, damaged, unknownType)),
                "certification storage tag" to ({ v: Int -> file(v, "14f4f4", "80", "820400") } to listOf(forbidden, unregistered, unknownCodec)),
                "string index storage tag" to
                    ({ v: Int -> file(v, "1819f4f4", stringIndex, "820400") } to listOf(forbidden, unregistered, unknownCodec)),
                "page pin algorithm" to
                    ({ v: Int -> file(v, "17f4f5", page9, payload = ByteArray(9)) } to listOf(forbidden, unregistered, unknownType)),
                "source index family" to
                    ({ v: Int -> file(v, "181af4f4", "850901010001", payload = hex("80")) } to listOf(forbidden, unregistered, unknownType)),
                "source index interval" to
                    ({ v: Int -> file(v, "181af4f4", "850101010001", payload = hex("80")) } to listOf(forbidden, outOfRange, outOfRange)),
                "source index key length" to
                    ({ v: Int -> indexed(v, hex("818541000000f480")) } to listOf(forbidden, wrongLength, wrongLength)),
                "admitted source index" to ({ v: Int -> indexed(v, hex("80")) } to listOf(forbidden, null, null)),
                "keys payload of another length" to
                    ({ v: Int -> file(v, "11f4f4", "820100", payload = hex("83808080")) } to listOf(wrongLength, wrongLength, wrongLength)),
                "keys payload of another type" to
                    ({ v: Int -> file(v, "11f4f4", "820100", payload = hex("61")) } to listOf(wrongType, wrongType, wrongType)),
                "snapshot locator out of place" to
                    ({ v: Int -> file(v) + locator(1) } to listOf(forbidden, misplaced, misplaced)),
            )
        for ((name, case) in cases) {
            val (build, expected) = case
            for (access in listOf(Access.WHOLE, Access.FORWARD)) {
                expected.forEachIndexed { index, finding ->
                    assertEquals(listOfNotNull(finding), findings(build(index + 2), access), "$name, version ${index + 2}, $access")
                }
            }
        }
    }

    /**
     * P7 3.3 R11 and P8-59: no frame after the fold stop is judged or opened, and code zero is `unregistered_value` in a
     * segment of any version.
     */
    @Test
    fun aKeysOrSealedFrameIsJudgedOnlyBeforeTheFoldStopAndCodeZeroAlways() {
        val digest = "5820" + "00".repeat(32)
        val entry = { cipher: String, suite: String -> hex("828183" + digest + cipher + "408185" + suite + digest + digest + "4040") }
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            for (stop in listOf(false, true)) {
                var data = header(4)
                var previous = headerIdentifier(data)
                val append = { next: ByteArray ->
                    data += next
                    previous = next.copyOfRange(next.size - 33, next.size - 1)
                }
                if (stop) append(frame(previous, "1863f5f4"))
                append(frame(previous, "11f4f4", "820101", payload = entry("01", "09")))
                append(frame(previous, "12f5f4", "830000$digest"))
                assertEquals(!stop, (7 to 94) in findings(data, access), "stop $stop, $access")
                // A keys frame with two counts of zero: refused before the stop (`malformed`), only `stopped` after it.
                val at = data.size
                append(frame(previous, "11f4f4", "820000", payload = entry("01", "09")))
                val refused = segments(data, access).first()[16] as List<*>
                val last = refused.map { it as List<*> }.single { (it[1] as ULong).toInt() == at }
                assertEquals(listOf(3uL, if (stop) 5uL else 2uL), last[8], "bad keys, stop $stop, $access")
            }
            // A keys frame whose payload is damaged is `damaged`, not `malformed`.
            val keys = file(4, "11f4f4", "820101", payload = entry("01", "09"))
            keys[keys.size - 36] = (keys[keys.size - 36].toInt() xor 1).toByte()
            val damaged = (segments(keys, access).first()[16] as List<*>).map { it as List<*> }.single()
            assertEquals(listOf(3uL, 1uL), damaged[8], "damaged keys, $access")
            for ((cipher, suite) in listOf("00" to "09", "01" to "00")) {
                val first = file(4, "11f4f4", "820101", payload = entry(cipher, suite))
                val data = first + frame(first.copyOfRange(first.size - 33, first.size - 1), "12f5f4", "830000$digest")
                assertEquals(true, (7 to 7) in findings(data, access), "cipher $cipher, suite $suite, $access")
            }
        }
    }

    /** P7 3 and 1.4: an unknown value of a content record is of R11, after the healed link of R5. */
    @Test
    fun anUnknownContentValueStandsAtTheContentStep() {
        // The seal scope of a clear frame is judged with the units (R14).
        assertEquals(14, findingStep("seal_scope_violated", null))
        val first = file(4)
        val index = frame(first.copyOfRange(first.size - 33, first.size - 1), "181af4f4", "850901010001", payload = hex("80"))
        val identifier = index.copyOfRange(index.size - 33, index.size - 1)
        index[index.size - 2] = (index[index.size - 2].toInt() xor 1).toByte()
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            val found = findings(first + index + frame(identifier), access)
            assertEquals(listOf(12, 5), found.map { it.first }.filter { it == 12 || it == 5 }, "order, $access $found")
        }
    }

    /** P7-41: a finding at the header is no difference of the structure level; the first counted frame is. */
    @Test
    fun aFindingAtTheHeaderLeavesTheDifferenceAtTheFirstCountedFrame() {
        val items =
            listOf(StructureKind.HEADER to null, StructureKind.FRAME to 17uL).map { (kind, type) ->
                StructureItem(kind = kind, size = 1, frameType = type, envelope = null, decoded = null, packMembers = null, countedFailure = true)
            }
        val difference = checkStructure(Header(registryVersion = 3uL, profile = null, canonical = 1uL), items, null)
        assertEquals(StructureDifference(1, StructureCheck.FRAME_SEQUENCE), difference)
    }

    /** P1 2.6a: the locator of a dedicated close is judged by its distance, header, root and commit. */
    @Test
    fun aPlacedSnapshotLocatorIsJudgedByItsClose() {
        // P7 1.4: the claim of either kind of index locator is of the items step (R4).
        assertEquals(listOf(4, 4), listOf("index_offsets", "index_locator").map { findingStep("index_claim_failed", it) })
        val claim = listOf<Pair<Int, Int?>>(18 to 99)
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            assertEquals(emptyList(), findings(publication(3, 0), access), "the close, $access")
            assertEquals(claim, findings(publication(3, 1), access), "another distance, $access")
            assertEquals(claim, findings(publication(4, 0), access), "a header of another version, $access")
        }
    }

    /**
     * P1 3.3, 3.2 and P8-59: a type of plain storage with an unknown codec, and a key entry of an unknown suite.
     * P1 5.4 step 0: a fault of a flag does not stop the look-up of a stored reference. P1-40c: a reference to an
     * unchecked target adds no finding.
     */
    @Test
    fun anUnknownCodecOrSuiteIsNoFaultOfItsOwn() {
        val digest = "5820" + "00".repeat(32)
        val keys = hex("828183" + digest + "01408185" + "09" + digest + digest + "4040")
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            val certification = findings(file(4, "14f4f4", "80", codec2), access)
            assertEquals(listOf<Pair<Int, Int?>>(5 to 1, 7 to 10), certification.sortedBy { it.first }, "certification, $access")
            assertEquals(listOf<Pair<Int, Int?>>(7 to 10), findings(file(4, "1819f4f4", stringIndex, codec2), access), "string index, $access")
            val unchecked = file(4, storage = codec2)
            val again = unchecked + frame(unchecked.copyOfRange(unchecked.size - 33, unchecked.size - 1), storage = "820300")
            assertEquals(1, findings(again, access).count { it == (5 to 1) }, "unchecked target, $access")
            val target = file(3)
            for ((storage, expected) in listOf("820300" to listOf(7 to 10), "820301" to listOf(13 to 103, 7 to 10))) {
                val previous = target.copyOfRange(target.size - 33, target.size - 1)
                val reference = target + frame(previous, "08f4f4", storage = storage)
                assertEquals(expected.toSet(), findings(reference, access).toSet(), "reference $storage, $access")
            }
            for (version in 3..4) {
                val first = file(version, "11f4f4", "820101", payload = keys)
                val sealed = frame(first.copyOfRange(first.size - 33, first.size - 1), "12f5f4", "830000$digest")
                // P8-59: an unheld suite is `unregistered_value` for the frame at the reader's version and no violation above it.
                assertEquals(version == 3, (7 to 7) in findings(first + sealed, access), "suite, version $version, $access")
            }
        }
    }

    /**
     * P8 7.2 step 1: the payload of a sealed frame is checked by its length and digest, whatever its storage holds, by a
     * reader that holds the type. P8-28 applies to such a reader in a segment of version 1 too, with one
     * `malformed_value` for one item (P1-9).
     */
    @Test
    fun aSealedPayloadIsCheckedWhateverItsStorageHolds() {
        val content = "8300005820" + "00".repeat(32)
        val zstd = "83020150" + hex(storedCheck(1uL, "a".encodeToByteArray()))
        val forbidden = 7 to 10
        val unregistered = 7 to 7
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            for (version in 2..4) {
                for (storage in listOf("820400", codec2)) {
                    val expected = listOf<Pair<Int, Int?>>(if (version <= 3) unregistered else forbidden)
                    assertEquals(expected, findings(file(version, "12f5f4", content, storage), access), "$storage, version $version, $access")
                }
                // P8 7.2 step 1 ends the procedure at a damaged payload, so the storage rule of P8-19 is not judged.
                val damaged = file(version, "12f5f4", content, zstd)
                damaged[damaged.size - 35 - 1] = 'b'.code.toByte()
                val found = findings(damaged, access)
                assertEquals(false, forbidden in found, "damaged, version $version, $access $found")
            }
            // A reference on a sealed frame: a damaged payload ends the procedure, and only a later tag is still a finding.
            for (version in 2..4) {
                val damaged = findings(file(version, "12f5f4", content, "820300"), access)
                assertEquals(version == 2, forbidden in damaged, "reference, version $version, $access $damaged")
                // The opaque reason: `malformed` (2) with that finding, else `damaged` (1).
                val frame = (segments(file(version, "12f5f4", content, "820300"), access).first()[16] as List<*>)[0] as List<*>
                assertEquals(if (version == 2) 2uL else 1uL, (frame[8] as List<*>)[1], "opaque reason, version $version, $access")
            }
            val older = findings(file(2, "12f5f4", content, "820400"), access, reader = 1)
            assertEquals(true, (5 to 1) in older, "version 1 reader, $access $older")

            val opener = header(1, canonical = "820201")
            val sealed = opener + frame(headerIdentifier(opener), "12f5f4", content)
            val closing = sealed + frame(sealed.copyOfRange(sealed.size - 33, sealed.size - 1), "0ff4f4", "80", "820400")
            val segment = segments(closing, access).first()
            val positions = (segment[17] as List<*>).map { (it as List<*>) }.filter { (it[0] as ULong) == 7uL }.map { it[3] }
            assertEquals(true, listOf(2uL, 0uL) in positions, "canonical, $access $positions")
            val index = (segment[16] as List<*>)[1] as List<*>
            val malformed = (index[10] as List<*>).map { it as List<*> }.filter { (it[0] as ULong) == 7uL }.map { (it[1] as List<*>)[1] }
            assertEquals(1, malformed.size, "closing index, $access")
            assertEquals(false, 10uL in malformed, "the reason of the envelope, $access")
        }
    }

    /** P10 section 1: an unregistered snapshot role is `malformed_value` at every registry version, inside a seal too. */
    @Test
    fun anUnregisteredSnapshotRoleInsideASealStopsNothing() {
        // A version 4 file whose one sealed frame holds a snapshot of role 9, and the segment key that opens it.
        val data = hex(
                "87010204018101810181018b0211f4f48201001828582000fe7e03c0e20a0162be6c1c48415a85040c507f041c1ea683af3f8f114baf50810158288281835820" +
                "0707070707070707070707070707070707070707070707070707070707070707014080582023f28385f6ee0e377f356f5103dd87f1be845dca90e3a74f61ae9a" +
                "4c873ab913808b0212f5f483000158209cb8f9d549d63e2b4488bd5042ef56d3bca952ba87d67d554fe2e1d8042d4221183c582065b87ace96d35b66d9d47d9e" +
                "566ec189f2da91a4e4b8bc6337b9e50c1a4e4e908101583cf18b6e43c49ddd7b231c7bfa483d2d31fd0cd80ad8897dc08974c3e856c94312224f8720714bf6b1" +
                "d049d8e29479b9c1f4f280fb9b5abde7f8a502495820df8cd3fae1eb0b2a03a2bb79d2e07491da5cee6608ebaeefa65e6368068b4d1c808b0201f5f484008182" +
                "010102010d58200aad6ea32f0b08084533728852d1795d8dc5c06a3cc84465bedaacb2258253c381014d828184018100810343613a62805820e646767fa19879" +
                "302befc57618c0388055e27bd7d4cc2f0abd8aefc54a209ebb808b0212f5f48300035820d69692770105b74f5e99d884a62645041d904c4364f1010e2159448d" +
                "779f44e01850582000e01383aabf581dc16ffebc852b0719c986306571f991356ec717c1590697ea81015850139afbe50b7768b3d9f0e77a46f6c954945d55dc" +
                "9adb8aac062dc4b78f4fe3a7d0c3aa07306c81b46fc1794ba60905da980cc5c9642e4a20fc8ad089634da8e3e35f28947b62e17105efd4f5713a4e825820931e" +
                "852f593438df3c14382df4ea4e89c998068a4c2bd50ef8323338f093264380",
        )
        val key = SegmentKey(ByteString(hex("07".repeat(32))), ByteString(ByteArray(32) { it.toByte() }))
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            val read = record(data, ContentCapacity(access = access), run = ReadRun(sealingInput = SealingInput(listOf(key))))
            val segment = (read[6] as List<*>).let { (it[1] as List<*>)[0] as List<*> }
            val found = (segment[16] as List<*>).flatMap { (it as List<*>)[10] as List<*> }.map { it as List<*> }
            val codes = found.map { (it[0] as ULong).toInt() to ((it[1] as List<*>).getOrNull(1) as ULong?)?.toInt() }
            assertEquals(true, (7 to 7) in codes, "$access $codes")
        }
    }

    /** P7 3.4: an admitted snapshot is `not_content`, so the commit after it names a state. */
    @Test
    fun aSnapshotFrameDoesNotEndTheStatePrefix() {
        val data = hex(
                "87010203018101810181018b0213f4f4800358203f789439c5b3772611aac628c9a5e8760fd733e2c8859341a15e7ad7076ef0e981014382028058203978f178" +
                "deb7bcf43324dd1cfad9c5d516f17bcac3d5d69eae925d8b6dea6a64808b020ef4f4820158200fff6b5a3a2c0ed094633fa8056b664cd61e75c0dbc058c172d4" +
                "100660a5768f0058203509b2354ccb23077193aa8d11f579a6d31f8490068cb9663d801d44923792518101405820d26d126ad8ef1d1c02419d5e05036ae69324" +
                "4d5baf28c27235da88ec4031e23c808b0201f5f484008182010102010d58200aad6ea32f0b08084533728852d1795d8dc5c06a3cc84465bedaacb2258253c381" +
                "014d828184018100810343613a62805820d51b556f7a3d1d8631328756f03328bf9b46a869d0ae79ab6769802cd368206d808b0206f5f4810118295820df9f2e" +
                "3adc2d73d7b72793bdb0233e56de1ed7ad44c842688dffa7211e105be681015829818282010082035820d26d126ad8ef1d1c02419d5e05036ae693244d5baf28" +
                "c27235da88ec4031e23c5820623fadb5e1c13667c2f839ad353dcdba19c7f4aa064a631590a7e5ac55367aa780",
        )
        val segment = segments(data, Access.WHOLE).first()
        val codes = (segment[16] as List<*>).flatMap { (it as List<*>)[10] as List<*> }.map { ((it as List<*>)[0] as ULong).toInt() }
        assertEquals(false, 19 in codes, "$codes")
    }

    /** P7 3.7: a forward read that stops at the item limit still reports the findings of the frames that it read. */
    @Test
    fun aStoppedForwardReadReportsTheFindingsOfItsFrames() {
        val data = File("../vectors/v2/P1/nesting-payload.plain-1023-accepted.bin").readBytes()
        val read = record(data, ContentCapacity(access = Access.FORWARD, itemsPerRead = 2uL))
        val segment = (read[6] as List<*>).let { (it[1] as List<*>)[0] as List<*> }
        val codes = (segment[16] as List<*>).flatMap { (it as List<*>)[10] as List<*> }.map { ((it as List<*>)[0] as ULong).toInt() }
        assertEquals(listOf(17, 22), codes)
    }

    /** P8 4.3: a sealed frame is under the key index of its envelope, also when it has no effective identifier. */
    @Test
    fun theKeyIndexOfASealedFrameIsReadFromAFailedEnvelope() {
        val zeros = "5820" + "00".repeat(32)
        // Its `decoded_length` is a text, so no identifier can be computed (P1 3.4).
        val noIdentifier = hex("8b0212f5f48300005820" + "00".repeat(32) + "6178" + zeros + "810140" + zeros + "80")
        val data = header(2) + noIdentifier
        val frame = readWire(WireBytes.of(data), WireLimits(16uL, 1uL shl 20, 1uL shl 20, 1uL shl 20)).segments.single().frames.single()
        assertEquals(0, sealedKeyIndex(frame))
    }

    /** P1 6.3a: a value that the reader does not know is no violation and never replaces the depth refusal. */
    @Test
    fun anUnknownValueNeverReplacesTheDepthRefusal() {
        // Quads whose one graph run has tag 3, then arrays nested past the limit.
        val data = file(4, "02f5f4", "820101", payload = hex("8481828103" + "81".repeat(1100) + "00"))
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            assertEquals(true, findings(data, access).any { it.second == 100 }, "$access")
            assertEquals(false, findings(data, access, reader = 2).any { it.second == 100 }, "version 2 reader, $access")
        }
    }

    /** P2-58 to P2-62: in an index above its version, a reader bounds the frame types by the ones that it holds. */
    @Test
    fun anIndexFrameTypeIsUnknownWhenTheReaderDoesNotHoldIt() {
        val index = { type: String -> hex("868182" + type + "0180840000008058" + "20" + "00".repeat(32) + "810180") }
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            val read = { type: String, reader: Int -> findings(file(2, "0ff4f4", "82005820" + "00".repeat(32), payload = index(type)), access, reader) }
            assertEquals(read("181b", 1), read("11", 1), "version 1 reader, $access")
            assertEquals(false, read("181b", 2) == read("11", 2), "version 2 reader, $access")
        }
    }

    /**
     * P8-62, P8 6.7: a sealed frame is resolved once steps 8 and 9 passed, also when it gives the fold no inner frame.
     * A member index directly after one that is no pack breaks the layout.
     */
    @Test
    fun aSealedFrameWithoutAnInnerFrameIsResolvedByItsOpenedType() {
        val content = "8300005820" + "00".repeat(32)
        // An ordinary frame takes ordinal 0, which no sealed frame has (P8).
        var data = file(2)
        repeat(2) { data += frame(data.copyOfRange(data.size - 33, data.size - 1), "12f5f4", content) }
        val segment = readWire(WireBytes.of(data), WireLimits(16uL, 1uL shl 20, 1uL shl 20, 1uL shl 20)).segments.single()
        val (held, index) = segment.frames.takeLast(2).map { it.position }
        val members = mapOf(index to MemberIndex(index, 2, 0, 0uL, emptyList()))
        for ((type, broken) in listOf(1uL to listOf(index), 9uL to emptyList())) {
            val opened = OpenedSegment(members = members, openedTypes = mapOf(held to type, index to 10uL))
            val found = judgeSegmentMemberIndexes(0, segment, opened, SegmentContent()).filter { it.code == "malformed_value" }
            assertEquals(broken, found.map { it.position }, "inner type $type")
        }

        // Traces 2, 3, 5 and 21 of the layout: an unresolved frame alone makes the candidate, and the counts restart at it.
        val unresolved = { at: Int -> FrameView(at, at, false, true, 0) }
        val pack = { at: Int, size: Int ->
            val units = object : AbstractMap<Int, ByteString>() {
                override val entries: Set<Map.Entry<Int, ByteString>> = emptySet()
                override val size: Int = size
            }
            FrameView(at, at, false, true, 0, resolved = true, isPack = true, packUnits = units)
        }
        val closing = { at: Int, start: ULong ->
            FrameView(at, at, false, true, 0, resolved = true, isMemberIndex = true, memberIndex = MemberIndex(at, at, 0, start, emptyList()))
        }
        val traces =
            listOf(
                listOf(unresolved(1), pack(2, 5), closing(3, 1uL)) to emptySet<Int>(),
                listOf(unresolved(1), closing(2, 1uL)) to setOf(2),
                listOf(unresolved(1), closing(2, 0uL)) to emptySet(),
                listOf(pack(1, 1 shl 20), unresolved(2), pack(3, 1), closing(4, 0uL)) to emptySet(),
                // A sealed neighbour under the key with no effective identifier breaks the layout.
                listOf(unresolved(1), FrameView(2, null, false, true, 0), closing(3, 0uL)) to setOf(3),
            )
        for ((frames, broken) in traces) assertEquals(broken, judgeMemberIndexes(frames).broken.keys, "$frames".take(80))
    }

    /**
     * P1 6.7: a `decoded_length` rule of the part of a type loses no framing, and the item limit at a region that
     * cannot be delimited tests no candidate in it and reports no `item_count`. P7 1.3 VISIBILITY counts the `sealed`
     * items of the file by their bytes, and not a failing item that an accepted resync item begins in (P1-102).
     */
    @Test
    fun framingAndTheItemLimitAtARegion() {
        val digest = "5820" + "00".repeat(32)
        val unopened = listOf(2, 0, 1, 0)
        val unreadable = header(3, algorithm = "07")
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            assertEquals(unopened, visible(file(1, "12f5f4"), access), "version 1 segment, $access")
            assertEquals(unopened, visible(unreadable + frame(headerIdentifier(unreadable), "12f5f4"), access), "unreadable, $access")
            assertEquals(unopened, visible(file(3, "12f5f4") + hex("820900"), access, limit = 2uL), "item limit, $access")
            val (cut, _) = holdingResync(3) { header(3) + frame(ByteArray(32), "12f5f4", payload = it) }
            assertEquals(listOf(1, 0), visible(cut, access), "cut by a resync item, $access")
        }
        val types =
            listOf(
                Triple("08f5f4", blob, ""),
                Triple("0cf5f4", "838201${digest}008101", "a"),
                Triple("0ef4f4", "8201$digest", "a"),
            )
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            for ((type, content, payload) in types) {
                // The item before the frame holds a resync item, which a loss of framing at the frame would accept.
                val (data, _) =
                    holdingResync(3) {
                        val first = file(3, payload = it)
                        first + frame(first.copyOfRange(first.size - 33, first.size - 1), type, content, payload = payload.encodeToByteArray())
                    }
                assertEquals(1, segments(data, access).size, "type $type, $access")
            }
            val (region, at) = holdingResync(3) { header(3) + hex("ffff") + it }
            for ((limit, offsets) in listOf(2uL to listOf(0), 3uL to listOf(0, at))) {
                val record = record(region, ContentCapacity(access = access, itemsPerRead = limit))
                val read = (record[6] as List<*>)
                assertEquals(offsets, (read[1] as List<*>).map { ((it as List<*>)[1] as ULong).toInt() }, "limit $limit, $access")
                if (limit == 2uL) {
                    assertEquals(listOf(8), (read[2] as List<*>).map { (((it as List<*>)[0]) as ULong).toInt() }, "findings, $access")
                }
            }
        }
    }

    /** P1 6.7 judges framing as a reader of version 1 does, also at and after an opener that only this reader finds malformed. */
    @Test
    fun framingIsJudgedByVersionOneAtAnOpenerThatOnlyThisReaderFindsMalformed() {
        val malformed = 7
        val hash7 = { v: Int, item: ByteArray -> header(v, algorithm = "07", lineage = hex(CborOut.encode(listOf(2, listOf(item, 1))))) }
        val xy = { item: ByteArray -> "xx".encodeToByteArray() + item + "yy".encodeToByteArray() }
        for (access in listOf(Access.WHOLE, Access.FORWARD)) {
            // Version 1 cannot read the header of version 1, so the scan runs.
            val (torn, found) = holdingResync(1) { hash7(1, it) }
            assertEquals(found, extents(torn, access).last()[0], "header of version 1, $access")
            for (version in 2..3) {
                val (first, _) = holdingResync(version) { hash7(version, it) }
                assertEquals(listOf(listOf<Int?>(0, first.size, malformed)), extents(first, access), "first header, version $version, $access")

                val (whole, _) = holdingResync(version) { file(version, payload = it) + header(version, algorithm = "07") }
                val second = whole.size - header(version).size
                assertEquals(
                    listOf(listOf(0, second, null), listOf<Int?>(second, whole.size - second, malformed)),
                    extents(whole, access).map { if (it[0] == 0) it.take(2) + null else it },
                    "later header, version $version, $access",
                )

                // The header with an unknown canonical form keeps its chain: a linked frame holds framing and a broken one loses it.
                val opener = header(version, canonical = "820207")
                val (linked, _) = holdingResync(version) { opener + frame(headerIdentifier(opener), payload = xy(it)) }
                assertEquals(listOf(listOf<Int?>(0, linked.size, malformed)), extents(linked, access), "linked frame, version $version, $access")
                val (broken, at) = holdingResync(version) { opener + frame(ByteArray(32), payload = xy(it)) }
                assertEquals(listOf(0, at), extents(broken, access).map { it[0] }, "broken frame, version $version, $access")
                assertEquals(malformed, extents(broken, access).first()[2])

                // The content record of a type outside version 1 is malformed for this reader alone, and loses no framing.
                val (summary, _) = holdingResync(version) { file(version, "16f4f4", "80", payload = xy(it)) }
                assertEquals(listOf(0), extents(summary, access).map { it[0] }, "summary frame, version $version, $access")
            }
        }
    }
}
