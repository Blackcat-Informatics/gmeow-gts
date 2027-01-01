// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.ItemKind as InspectedKind
import ca.blackcatinformatics.gts.v2.WireEvent
import ca.blackcatinformatics.gts.v2.WireInspection
import ca.blackcatinformatics.gts.v2.inspectWire
import java.util.HexFormat
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.modes.GCMSIVBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter

/**
 * A payload with an item deeper than the nesting bound (P1 6.3a, P8 7.2). A typed failure that is decided before the refusal
 * point stands and leaves no refusal. Otherwise a reader of registry version 3 refuses the frame, whatever version its segment
 * declares. Each case is read with both accesses and is stated on the typed read result.
 */
class NestingBoundReadTest {
    /**
     * A clear frame; the content and the payload are the hex of their CBOR. `target` is the position a stored reference names, and
     * `transparent` is any value, so that a frame can hold one that is no boolean.
     */
    private data class Clear(
        val kind: Int,
        val content: String,
        val payload: String,
        val critical: Boolean = kind < 14 || kind == 18,
        val transparent: Any = kind == 16 || kind == 23,
        val target: Int? = null,
        val broken: Boolean = false,
        val digest: ByteArray? = null,
        val compressed: Boolean = false,
        val signatures: List<Any> = emptyList(),
    )

    /** One segment of the version given, written frame by frame with its links. A broken frame stores another identifier. */
    private class TestSegment(version: Int) {
        private val header = unhex("8701020%d01810181018101".format(version))
        private val opener = checkNotNull(decodeHeader(WireBytes.of(header), 0, version.toULong()).identifier).bytes
        private var head = opener
        private var ordinal = 0
        var data = header
            private set

        fun put(frame: Clear): TestSegment = put(frame, unhex(frame.payload))

        private fun put(frame: Clear, payload: ByteArray): TestSegment {
            val fields =
                cbor(frame.kind) + cbor(frame.critical) + cbor(frame.transparent) + unhex(frame.content) + cbor(payload.size) +
                    cbor(frame.digest ?: payloadDigest(payload))
            head = frameIdentifier(head, fields)
            val stored = if (frame.compressed) rawBlockFrame(payload) else payload
            val storage =
                when {
                    frame.target != null -> cbor(listOf(3, frame.target)) + cbor(ByteArray(0))
                    frame.compressed -> cbor(listOf(2, 1, storedCheck(1uL, stored))) + cbor(stored)
                    else -> cbor(listOf(1)) + cbor(stored)
                }
            val named = head.copyOf()
            if (frame.broken) named[0] = (named[0].toInt() xor 1).toByte()
            data += unhex("8b02") + fields + storage + cbor(named) + cbor(frame.signatures)
            if (frame.transparent != true) ordinal += 1
            return this
        }

        /** A keys frame that installs the one key entry of the test key (P8 4.3). */
        fun keys(): TestSegment = put(KEYS)

        /** A sealed frame under key entry 0 whose plaintext is [record], padded (P8 6.5, 7.2). */
        fun seal(record: ByteArray, broken: Boolean = false): TestSegment {
            val padded = record.copyOf(padme(record.size))
            val associated = cbor(listOf(opener, KEY_ID, ByteArray(0), 0, ordinal))
            val (aead, commitment) = deriveSealKeys(SEGMENT_KEY)
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(commitment, "HmacSHA256"))
            mac.update(associated)
            val verifier = mac.doFinal(padded)
            val cipher = GCMSIVBlockCipher(AESEngine.newInstance())
            cipher.init(true, AEADParameters(KeyParameter(aead), 128, verifier.copyOf(12), associated))
            val out = ByteArray(cipher.getOutputSize(padded.size))
            val written = cipher.processBytes(padded, 0, padded.size, out, 0)
            val stored = out.copyOf(written + cipher.doFinal(out, written))
            return put(Clear(18, hex(cbor(listOf(0, ordinal, verifier))), "", broken = broken), stored)
        }

        private fun rawBlockFrame(payload: ByteArray): ByteArray {
            val block = payload.size shl 3 or 1
            return zstdHeader(payload.size.toULong()) + ByteArray(3) { (block shr 8 * it).toByte() } + payload
        }
    }

    /** The state of one frame: its payload state, its opaque reason or null, and its findings as `code/reason`. */
    private data class Outcome(val payload: String, val opaque: String?, val findings: List<String>)

    private fun refused(opaque: String = "exceeds_capacity", findings: List<String> = listOf(DEPTH)) = Outcome("unchecked", opaque, findings)

    private fun malformed(reason: String) = Outcome("verified", "malformed", listOf("malformed_value/$reason"))

    private fun segment(version: Int, vararg frames: Clear): ByteArray = TestSegment(version).also { frames.forEach(it::put) }.data

    private fun sealed(version: Int, record: ByteArray, vararg after: Clear): ByteArray =
        TestSegment(version).keys().seal(record).also { after.forEach(it::put) }.data

    /** The record of an inner frame with plain storage. */
    private fun inner(kind: Int, content: String, payload: String, digest: ByteArray? = null): ByteArray {
        val decoded = unhex(payload)
        return unhex("86") + cbor(kind) + unhex(content) + cbor(decoded.size) + cbor(digest ?: payloadDigest(decoded)) + unhex("8101") + cbor(decoded)
    }

    /** The results of reading [data] with access `whole` and with access `forward`. */
    private fun results(data: ByteArray, reader: Int = 3, limits: ContentCapacity = ContentCapacity()): List<FileResult> =
        Access.entries.map { access ->
            val capacity = limits.copy(access = access)
            val held = if (reader > 1) SealingInput(listOf(SegmentKey(ByteString(KEY_ID), ByteString(SEGMENT_KEY)))) else null
            val inputs = ReadInputs(registryVersion = reader, sealingInput = held)
            val bytes = WireBytes.of(data)
            fileResult(readContent(bytes, capacity, inputs, admitKeys(capacity, inputs)), bytes, capacity)
        }

    private fun outcome(frame: FrameRecord): Outcome {
        val result = frame.result
        val named = frame.findings.map { finding -> CODES.getValue(finding.code) + (finding.reason?.let { "/" + REASONS.getValue(it) }.orEmpty()) to finding }
        for ((name, finding) in named) {
            // The refusal states the extent of the item of the frame and the refused depth.
            if (name == DEPTH) assertEquals(listOf<Any?>(result.position, result.offset, result.length, 1025uL), listOf(finding.position, finding.offset, finding.length, finding.count))
        }
        val payload =
            when (result.payload) {
                VerifiedPayload -> "verified"
                DamagedPayload -> "damaged"
                is UncheckedPayload -> "unchecked"
            }
        // Each frame stands past the last commit, and a row may name a term of no frame.
        val ignored = setOf("uncommitted_tail", "forward_reference", "missing_dependency")
        return Outcome(payload, (result.fold as? OpaqueFold)?.reason?.text, named.map { it.first }.filter { it.substringBefore('/') !in ignored })
    }

    /** The registry version and the capacity of a reader. */
    private class Reader(val version: Int = 3, val limits: ContentCapacity = ContentCapacity())

    /** Requires the outcome of the frame at index [at] of the last segment, under both accesses. */
    private fun check(label: String, data: ByteArray, at: Int, want: Outcome, by: Reader = Reader()) {
        for ((access, file) in Access.entries.zip(results(data, by.version, by.limits))) {
            assertEquals(want, outcome(file.segments.last().frames[at]), "$label, $access")
        }
    }

    @Test
    fun aTypedFailureBeforeTheRefusalPointStands() {
        val cases =
            listOf(
                Failure(3, 1, ID_BASE, "828180$CHAIN", "inconsistent_counts"),
                // The base is judged against the terms before the frame, and a newer term kind in the payload is no failure.
                Failure(4, 1, ID_BASE, "82818209${CHAIN}80", "inconsistent_counts"),
                Failure(3, 3, QUADS, "838180${CHAIN}80", "wrong_length"),
                Failure(3, 4, QUADS, "858180${CHAIN}808080", "wrong_length"),
                Failure(3, 5, "8101", "818260$CHAIN", "wrong_type"),
                Failure(3, 10, "84${ZERO}0582030001", "81$CHAIN", "unregistered_value"),
                Failure(3, 10, "84${ZERO}02810102", "8280$CHAIN", "wrong_length"),
                Failure(3, 11, "83${ZERO}0101", "8280$CHAIN", "wrong_length"),
                Failure(3, 13, "820100", "828180$CHAIN", "wrong_length"),
                // The role of a snapshot is judged before its body, and the body is any item.
                Failure(3, 19, "80", "8200$CHAIN", "unregistered_value"),
                Failure(4, 19, "80", "8204$CHAIN", "unregistered_value"),
                Failure(3, 19, "80", "820182a0$CHAIN", "wrong_type"),
                // A summary of no frame, and of a later one, whatever its payload.
                Failure(3, 22, "820000", "81${chain(1100)}", "out_of_range"),
                Failure(3, 22, "820001", "81${chain(1100)}", "out_of_range"),
                Failure(3, 24, "8102", "81$CHAIN", "out_of_range"),
                Failure(3, 24, "8101", "81$CHAIN", "wrong_length"),
                Failure(3, 24, "8101", "8f$CHAIN", "wrong_type"),
                Failure(3, 25, "860081018201${ZERO}010901", "81$CHAIN", "unregistered_value"),
                // The grammar of a keys payload goes on past a cipher and a suite that the reader does not hold (P8-59).
                Failure(3, 17, "820100", "8281${chain(1100)}", "wrong_length"),
                Failure(4, 17, "820100", "828183${ZERO}09${CHAIN}80", "wrong_type"),
                Failure(4, 17, "820001", "8280818509${CHAIN}404040", "wrong_type"),
                Failure(3, 17, "820000", "8281${chain(1100)}", "out_of_range"),
                // The byte after the one item of the payload stands before the refusal point.
                Failure(3, 2, QUADS, ONE_QUAD + chain(1024), "wrong_length"),
            )
        for (case in cases) {
            check("type ${case.kind} ${case.content} in version ${case.version}", segment(case.version, Clear(case.kind, case.content, case.payload)), 0, malformed(case.reason))
        }
        val summary = Clear(22, "820001", "8180${chain(1100)}")
        check("summary of an admitted interval", segment(3, Clear(2, QUADS, ONE_QUAD), summary), 1, malformed("wrong_length"))
        val index = Clear(15, "8201$ZERO", "86818180$CHAIN")
        check("index after a stop", segment(4, STOP, index), 1, malformed("wrong_length"))
        // The term IDs of a frame that is not folded stay reserved.
        val terms = segment(3, Clear(1, TERMS, "828180${chain(1100)}"), Clear(1, NEXT_TERMS, ONE_TERM))
        check("terms after a failed frame", terms, 1, FOLDED)
    }

    @Test
    fun aCountOfItemsAboveTheIntegerRangeEndsNoSnapshotBody() {
        // The body announces 2^64 - 1 items and its first item announces two more, so the count of open items passes 2^64.
        val body = "82019b" + "ff".repeat(8) + "82"
        // Each item before the one at depth 1025 agrees with the grammar, so no typed failure stands before the refusal.
        val deep = segment(3, Clear(19, "80", body + chain(1021)))
        check("deep body", deep, 0, refused())
        assertEquals(listOf<List<Any?>>(listOf("unchecked", true, null)), inspected(deep), "deep body, inspection")
        // The same body without an item too deep ends before the items that it announces.
        check("torn body", segment(3, Clear(19, "80", body)), 0, malformed("wrong_length"))
    }

    private class Failure(val version: Int, val kind: Int, val content: String, val payload: String, val reason: String)

    @Test
    fun aCertificationIsJudgedInTheOrderOfItsBytes() {
        // A certification follows a header of its own, so it stands in a second segment (P11 1.1).
        fun certified(payload: String) = segment(3, Clear(2, QUADS, ONE_QUAD)) + segment(3, Clear(20, "80", payload))
        // The record has four elements, so its first byte decides before the refusal point and before every byte after it.
        for (tail in listOf("00", "a0", "f6", "1801")) check(tail, certified("81".repeat(1100) + tail), 0, malformed("wrong_length"))
        // A statement of the wrong type stands before a map and before a trailing byte.
        check("statement", certified("8400a081018000"), 0, malformed("wrong_type"))
        // The size limit is judged before the payload is parsed.
        check("size", certified("00".repeat((1 shl 20) + 1)), 0, malformed("out_of_range"))
    }

    @Test
    fun aRefusalStandsWhereNoTypedFindingOfThePayloadIsMade() {
        val shallow = Clear(2, QUADS, SHALLOW_ROWS)
        val deepKeys = Clear(17, "820100", "8281${chain(1100)}")
        val index = Clear(15, "8201$ZERO", "8681821863${CHAIN}80808080")
        val broken = refused("chain_break", listOf("chain_break", DEPTH))
        val stopped = refused("stopped")
        fun fieldRule(reason: String) = refused("malformed", listOf("malformed_value/$reason", DEPTH))
        val sealedIndex = refused("malformed", listOf(DEPTH, FORBIDDEN))
        val cases =
            listOf(
                Case(3, 0, refused(), Clear(19, "80", "8201$CHAIN")),
                Case(3, 0, refused(), Clear(6, "8101", DEEP)),
                Case(3, 0, refused(), Clear(6, "8101", DEEP, compressed = true)),
                // A value of a newer version in the payload or in a summary entry is no failure.
                Case(4, 0, refused(), Clear(2, QUADS, NEWER_ROWS)),
                Case(4, 1, refused(), Clear(2, QUADS, ONE_QUAD), Clear(22, "820001", "81830901${chain(1022)}")),
                // The content of a frame with a broken link is not judged, and a held type is not unknown (P2-58).
                Case(4, 0, broken, Clear(2, "820100", NEWER_ROWS, broken = true)),
                Case(3, 0, broken, shallow.copy(broken = true)),
                Case(3, 0, broken, deepKeys.copy(broken = true)),
                Case(3, 0, broken, SOURCE_INDEX.copy(broken = true)),
                // Neither is that of a frame whose envelope breaks a field rule.
                Case(3, 0, fieldRule("forbidden_combination"), shallow.copy(critical = false)),
                Case(3, 0, fieldRule("forbidden_combination"), Clear(17, "820100", "81${chain(1024)}", critical = true)),
                Case(3, 0, fieldRule("forbidden_combination"), Clear(19, "80", "8200$CHAIN", critical = true)),
                Case(2, 0, fieldRule("forbidden_combination"), Clear(22, "820000", chain(1024))),
                Case(3, 0, fieldRule("wrong_length"), Clear(19, "8100", "8201$CHAIN")),
                Case(3, 0, fieldRule("wrong_length"), Clear(24, "80", "81${chain(1024)}")),
                // After the fold has stopped only an index is judged, and not for a value of a newer version.
                Case(4, 1, stopped, STOP, shallow),
                Case(4, 1, stopped, STOP, SOURCE_INDEX),
                Case(4, 1, stopped, STOP, Clear(15, "8201$ZERO", "868081828209${CHAIN}80808080")),
                Case(4, 1, refused("malformed", listOf(FORBIDDEN, DEPTH)), STOP, shallow.copy(critical = false)),
                // The refusal and the rule of an index in a sealed segment (P8-28) stand together.
                Case(4, 1, sealedIndex, KEYS, index),
                Case(4, 0, sealedIndex, index.copy(content = "8200$ZERO"), KEYS),
            )
        for ((row, case) in cases.withIndex()) {
            check("row $row", segment(case.version, *case.frames.toTypedArray()), case.at, case.want)
        }
    }

    private class Case(val version: Int, val at: Int, val want: Outcome, vararg frames: Clear) {
        val frames = frames.toList()
    }

    @Test
    fun aReferenceHasItsOwnOutcomeBeforeThatOfItsRefusedTarget() {
        val deep = Clear(6, "8101", DEEP)
        val rows = Clear(2, QUADS, SHALLOW_ROWS)
        val lost = Outcome("damaged", "damaged", listOf("damaged_frame/reference_target"))
        // The reference takes the refusal of its target and repeats no finding of it (P1-40c).
        val pair = segment(3, deep, deep.copy(target = 0), deep.copy(target = 1))
        check("target", pair, 0, refused())
        check("reference", pair, 1, refused(findings = emptyList()))
        check("reference of a reference", pair, 2, lost)
        check("target of another type", segment(3, deep, rows.copy(target = 0)), 1, lost)
        // The declared length is charged before the target is looked up.
        val total = ContentCapacity(decodedBytesPerRead = (DEEP.length / 2 * 3 / 2).toULong())
        check("target above the total", pair, 1, refused(findings = listOf("exceeds_capacity/total_decoded")), Reader(limits = total))
        // The target is malformed, so the reference has a verified payload of its own.
        val failed = segment(3, rows, rows.copy(target = 0))
        for (at in 0..1) check("malformed target", failed, at, malformed("wrong_length"))
        // Only the content record of the target is malformed: the reference is refused for its own payload, with a finding.
        val newer = segment(4, Clear(2, "820100", NEWER_ROWS), Clear(2, QUADS, NEWER_ROWS, target = 0))
        check("target of a malformed content", newer, 0, malformed("out_of_range"))
        check("reference of its own content", newer, 1, refused())
    }

    @Test
    fun aPayloadWithoutARefusalKeepsItsOutcome() {
        check("depth 1024", segment(3, Clear(7, "8101", hidden(508))), 0, FOLDED)
        val damaged = Outcome("damaged", "damaged", listOf("damaged_frame/payload_digest"))
        check("damaged", segment(3, Clear(6, "8101", DEEP, digest = ByteArray(32))), 0, damaged)
        val healed = Outcome("verified", "malformed", listOf("healed_link", "malformed_value/wrong_length"))
        check("healed", segment(3, Clear(2, QUADS, SHALLOW_ROWS, broken = true), Clear(2, QUADS, ONE_QUAD)), 0, healed)
    }

    @Test
    fun onlyAReaderOfVersionThreeRefusesAndOnlyAPayloadThatIsCbor() {
        val cborTypes = setOf(1, 2, 3, 4, 5, 6, 7, 10, 11, 13, 15, 17, 19, 20, 21, 22, 24, 25, 26)
        for ((kind, content) in CONTENTS) {
            // A broken link leaves the content unjudged, so the refusal has no other outcome.
            val frame = Clear(kind, content, chain(1024), broken = true)
            for (version in 1..3) {
                for (reader in 1..3) {
                    val want = if (reader == 3 && kind in cborTypes) 1 else 0
                    val data = segment(version, frame)
                    val found = results(data, reader).map { file -> outcome(file.segments[0].frames[0]).findings.count { it == DEPTH } }
                    assertEquals(listOf(want, want), found, "type $kind, version $version, reader $reader")
                }
            }
        }
    }

    @Test
    fun theVersionOfTheReaderBoundsTheWireFramingOfEverySegment() {
        for (version in 1..3) {
            val opener = segment(version)
            // The item is an array of two whose second element is not reached.
            val data = opener + unhex("82" + CHAIN + "00")
            for (reader in 1..3) {
                for (file in results(data, reader)) {
                    val depth = file.findings.filter { it.reason == REASON_CODES.getValue("nesting_depth") }.map { listOf<Any?>(it.position, it.offset, it.length, it.count) }
                    val want = if (reader == 3) listOf(listOf<Any?>(null, opener.size + 1024L, 1L, 1025uL)) else emptyList()
                    assertEquals(want, depth, "version $version, reader $reader")
                }
            }
        }
    }

    @Test
    fun theKindOfASummaryEntryIsReadBeforeItsLength() {
        val unknown = Outcome("verified", "unknown_frame_type", listOf(UNKNOWN_TYPE))
        for ((version, payload, want) in listOf(
            Triple(4, "81820900", unknown),
            Triple(3, "81820900", malformed("unregistered_value")),
            Triple(3, "81820100", malformed("wrong_length")),
            Triple(3, "8180", malformed("wrong_length")),
            Triple(3, "8183090180", malformed("unregistered_value")),
            Triple(3, "82$SEED_ENTRY$SEED_ENTRY", malformed("unordered_or_repeated")),
            // The size limit is that of the whole payload.
            Triple(3, "81${chain(70_000)}", malformed("out_of_range")),
        )) {
            check(payload.take(40), segment(version, Clear(2, QUADS, ONE_QUAD), Clear(22, "820001", payload)), 1, want)
        }
    }

    @Test
    fun anOptionTagOfAStringIndexIsJudgedByItsPart() {
        // The envelope check judges the shape, so the link holds, and a tag of a newer version is unknown (P1 2.7, P2-62).
        for (version in 3..4) {
            for (member in listOf("8100", "820000", "8103", "83030000")) {
                for (payload in listOf(chain(1101), "80")) {
                    val data = segment(version, Clear(25, "8600${member}8201${ZERO}010101", payload))
                    val want =
                        when {
                            version == 3 || member in setOf("8100", "820000") -> malformed("unregistered_value")
                            payload == "80" -> Outcome("verified", "unknown_frame_type", listOf(UNKNOWN_TYPE))
                            else -> refused()
                        }
                    check("$member in version $version", data, 0, want)
                    for (file in results(data)) assertEquals(LinkState.LINKED, file.segments[0].frames[0].result.link)
                }
            }
        }
    }

    @Test
    fun aStatePageIsJudgedByTheAlgorithmOfItsPinAndHasAResultWithABrokenLink() {
        fun page(pin: String, broken: Boolean = false) = segment(3, Clear(23, "8601$ZERO${pin}01000009", "00".repeat(9), broken = broken))
        check("algorithm 1", page("828201$ZERO"), 0, FOLDED)
        // The text gives a length to the digests of algorithm 1 alone.
        check("algorithm 2", page("8282025830" + "00".repeat(48)), 0, malformed("unregistered_value"))
        check("broken link", page("828201$ZERO", broken = true), 0, Outcome("verified", null, listOf("chain_break")))
    }

    @Test
    fun aMalformedCriticalFrameOfAnUnknownTypeStopsTheFold() {
        // The type 64 is above the reader's version, and its payload digest is one byte short (P1 3.3, P2-59).
        val unknown = Clear(64, "80", "80", critical = true, digest = ByteArray(31))
        val data = segment(4, unknown, Clear(2, QUADS, ONE_QUAD))
        check("unknown frame", data, 0, Outcome("damaged", "malformed", listOf("unsupported_critical", "malformed_value/wrong_length")))
        check("frame after it", data, 1, Outcome("verified", "stopped", emptyList()))
    }

    @Test
    fun anUnknownCriticalTypeIsReportedBeforeTheOtherFindingsOfItsFrame() {
        // The item step reports the type and a malformed field, in the order of their codes; the link and the payload come later (P7 1.4).
        val unknown = Clear(64, "80", "80", critical = true)
        fun found(payload: String, opaque: String, finding: String) = Outcome(payload, opaque, listOf("unsupported_critical", finding))
        val content = segment(4, unknown.copy(content = "811801", broken = true))
        check("malformed content", content, 0, found("verified", "malformed", "malformed_value/not_deterministic"))
        check("broken link", segment(4, unknown.copy(broken = true)), 0, found("verified", "chain_break", "chain_break"))
        val damaged = segment(4, unknown.copy(digest = ByteArray(32)), Clear(2, QUADS, ONE_QUAD))
        check("payload digest", damaged, 0, found("damaged", "damaged", "damaged_frame/payload_digest"))
        check("frame after it", damaged, 1, Outcome("verified", "stopped", emptyList()))
    }

    @Test
    fun theTwoRootsOfASealedFrameAreBoundedOnTheirOwn() {
        val critical = Outcome("verified", "unsupported_critical", listOf("unsupported_critical"))
        val cases =
            listOf(
                // The record: its content stands at depth 2.
                SealedCase(4, 3, inner(12, chain(1022), "80"), critical),
                SealedCase(4, 3, inner(12, chain(1023), "80"), refused()),
                SealedCase(3, 3, inner(6, chain(1100), "80"), malformed("wrong_type")),
                SealedCase(3, 3, inner(8, "83820240008203${chain(1100)}", ""), refused()),
                // The decoded payload.
                SealedCase(3, 3, inner(6, "8101", DEEP), refused()),
                SealedCase(2, 3, inner(6, "8101", DEEP), refused()),
                // A refused suppression is an unopened sealed frame and no unfolded clear one.
                SealedCase(3, 3, inner(7, "8101", "81820688$CHAIN"), malformed("wrong_length")),
                SealedCase(3, 3, inner(7, "8101", hidden(509)), refused()),
                SealedCase(2, 2, inner(6, "8101", DEEP), FOLDED),
                SealedCase(3, 3, inner(11, "80", "8201$CHAIN"), refused()),
                SealedCase(3, 3, inner(11, "80", "8204$CHAIN"), malformed("unregistered_value")),
                SealedCase(3, 3, inner(11, "80", "820180"), FOLDED),
                SealedCase(4, 3, inner(11, "80", "820180"), FOLDED),
                SealedCase(3, 3, inner(6, "8102", "8280${chain(1100)}"), malformed("wrong_length")),
                SealedCase(4, 3, inner(2, "820100", NEWER_ROWS), malformed("out_of_range")),
                SealedCase(4, 3, inner(1, ID_BASE, "828180${chain(1100)}"), malformed("inconsistent_counts")),
                SealedCase(3, 3, inner(10, "820001", "81${chain(1100)}"), malformed("wrong_length")),
                SealedCase(3, 3, inner(6, "8101", DEEP, digest = ByteArray(32)), Outcome("damaged", "damaged", listOf("damaged_frame/payload_digest"))),
            )
        for ((row, case) in cases.withIndex()) {
            val data = sealed(case.version, case.record, BLOB)
            check("row $row", data, 1, case.want, Reader(case.reader))
            for (file in results(data, case.reader)) {
                val after = if (case.want == critical) "stopped" else null
                assertEquals(after, outcome(file.segments[0].frames[2]).opaque, "row $row")
                assertEquals(if (case.want == FOLDED) 0 else 1, (file.visible as? IncompleteVisibility)?.unopenedSealed ?: 0, "row $row")
                // No frame here is a clear suppression.
                assertEquals(0, (file.visible as? IncompleteVisibility)?.unfoldedSuppress ?: 0, "row $row")
                if (case.want == refused()) assertEquals(IntegrityState.INTACT_UNCHECKED, file.segments[0].result.integrity, "row $row")
            }
        }
    }

    private class SealedCase(val version: Int, val reader: Int, val record: ByteArray, val want: Outcome)

    @Test
    fun anInnerRecordIsJudgedInTheOrderOfItsBytes() {
        val bindings = "8606810101$ZERO"
        val unknownCodec = refused("unknown_codec", listOf("unknown_enumeration_value/unknown_codec"))
        for ((versions, record, want) in listOf(
            // A plaintext that holds no complete item is of a wrong length, whatever its bytes before the fault (P8 7.2 step 8).
            Triple(3 to 3, "ff", malformed("wrong_length")),
            Triple(3 to 3, "1c", malformed("wrong_length")),
            Triple(3 to 3, "86ff", malformed("wrong_length")),
            Triple(3 to 3, "861c", malformed("wrong_length")),
            Triple(3 to 3, "5f00", malformed("wrong_length")),
            Triple(3 to 3, "bf00ff", malformed("wrong_length")),
            Triple(3 to 3, "8618021c", malformed("wrong_length")),
            Triple(2 to 2, "8618021c", malformed("wrong_length")),
            Triple(3 to 3, "861802", malformed("wrong_length")),
            // The record is judged up to its first item too deep, so an inner payload that is an array is of a wrong type.
            Triple(3 to 3, "8606821801818181${chain(1100)}", malformed("wrong_length")),
            Triple(3 to 3, "${bindings}8101$CHAIN", malformed("wrong_type")),
            Triple(3 to 3, "${bindings}80$CHAIN", malformed("wrong_length")),
            // A storage tag that the reader does not hold ends no judgement, and a shallow record gives its finding (P8-32).
            Triple(4 to 3, "${bindings}820900${chain(1100)}", malformed("wrong_type")),
            Triple(4 to 3, "${bindings}82090040", unknownCodec),
            Triple(4 to 3, "${bindings}82020940", unknownCodec),
            // No sealed frame has a stored reference, which registry version 3 adds (P1-40b).
            Triple(3 to 3, "${bindings}82030040", malformed("forbidden_combination")),
            Triple(2 to 2, "${bindings}82030040", malformed("unregistered_value")),
            // The type 11 belongs to registry version 3 (P8 6.8, P2-57).
            Triple(2 to 3, "860b8000${ZERO}810140", malformed("forbidden_combination")),
            Triple(2 to 2, "860b8000${ZERO}810140", malformed("unregistered_value")),
            Triple(3 to 3, "860c8000${ZERO}810140", malformed("unregistered_value")),
            Triple(3 to 3, "860b810000${ZERO}810140", malformed("wrong_length")),
            // A compressed snapshot is refused at step 8: its bytes are no zstd frame, and no decoding reports that (P8-66).
            Triple(3 to 3, "860b8001${ZERO}8202014100", malformed("forbidden_combination")),
            Triple(4 to 3, "860b8001${ZERO}8202094100", malformed("forbidden_combination")),
            // A compressed payload has a decoded length of at least 1 (P1-35), judged after the padding.
            Triple(3 to 3, "8606810100${ZERO}82020140", malformed("forbidden_combination")),
            Triple(2 to 2, "8606810100${ZERO}82020140", malformed("forbidden_combination")),
            Triple(3 to 3, "8606810100${ZERO}82020140" + "01".repeat(9), malformed("padding")),
        )) {
            check("${versions.first} $record".take(120), sealed(versions.first, unhex(record)), 1, want, Reader(versions.second))
        }
    }

    @Test
    fun anInnerPayloadAboveTheCapacityLeavesTheSegmentUnchecked() {
        // The declared length decides at step 9 before the stored bytes are decoded.
        val data = sealed(3, unhex("860681011a00100000${ZERO}8202014100"))
        val limit = 1uL shl 16
        for ((limits, reason) in listOf(
            ContentCapacity(decodedBytesPerFrame = limit) to "decoded_size",
            ContentCapacity(decodedBytesPerRead = limit) to "total_decoded",
        )) {
            check(reason, data, 1, refused(findings = listOf("exceeds_capacity/$reason")), Reader(limits = limits))
            for (file in results(data, limits = limits)) assertEquals(IntegrityState.INTACT_UNCHECKED, file.segments[0].result.integrity, reason)
        }
    }

    @Test
    fun aSealedTermsFrameIsJudgedAndReservedAtTheTermCountOfTheFold() {
        // A clear terms frame that breaks a field rule still reserves its ID (P3-6), so the base 1 is the running count.
        val deepTerms = inner(1, NEXT_TERMS, "82818209$CHAIN")
        val counted = TestSegment(4).put(Clear(1, TERMS, "80", critical = false)).keys().seal(deepTerms)
        check("sealed terms", counted.data, 2, refused())
        // The IDs of an inner terms frame that is not folded stay reserved, for a sealed frame and for a clear one.
        val failed = inner(1, TERMS, "828180${chain(1100)}")
        check("sealed after sealed", TestSegment(3).keys().seal(failed).seal(inner(1, NEXT_TERMS, ONE_TERM)).data, 2, FOLDED)
        check("clear after sealed", sealed(3, failed, Clear(1, NEXT_TERMS, ONE_TERM)), 2, FOLDED)
    }

    @Test
    fun aSealedFrameIsOpenedOnlyWhereTheFoldReachesIt() {
        // The order 9 of a quads frame stops the fold, so the sealed frame after it is never opened.
        val stopped = TestSegment(4).keys().put(STOP).seal(inner(2, QUADS, NEWER_ROWS))
        check("after a stop", stopped.data, 2, Outcome("verified", "stopped", emptyList()))
        // A healed sealed frame of a newer inner type stops the fold as a linked one does (P8-33, P1-74).
        val healed = TestSegment(4).keys().seal(inner(12, "80", "80"), broken = true).put(BLOB)
        check("healed", healed.data, 1, Outcome("verified", "unsupported_critical", listOf("healed_link", "unsupported_critical")))
        check("after the healed frame", healed.data, 2, Outcome("verified", "stopped", emptyList()))
    }

    @Test
    fun aClearFrameAfterASealedFrameSettlesItsRefusal() {
        // A forward read decides the payloads after a sealed frame as the fold arrives, and then those of the next segment.
        val rows = Clear(2, QUADS, SHALLOW_ROWS)
        val deep = Clear(6, "8101", DEEP)
        val data = sealed(3, inner(6, "8101", DEEP), rows, deep) + segment(3, rows, deep)
        for (file in results(data)) {
            val found = file.segments.map { segment -> segment.frames.map(::outcome) }
            assertEquals(listOf(refused(), malformed("wrong_length"), refused()), found[0].drop(1))
            assertEquals(listOf(malformed("wrong_length"), refused()), found[1])
        }
    }

    @Test
    fun anInspectionSettlesARefusalAsTheReadDoes() {
        val rows = Clear(2, QUADS, SHALLOW_ROWS)
        val deepTerms = Clear(1, NEXT_TERMS, "828180${chain(1023)}")
        val quad = Clear(2, QUADS, ONE_QUAD)
        val certification = Clear(20, "80", chain(1100))
        val summary = Clear(22, "820001", "8180${chain(1100)}")
        val files =
            mapOf(
                // The term count of the frames before, which the second file contradicts.
                "term count" to segment(1, deepTerms.copy(content = TERMS), deepTerms),
                "other term count" to segment(1, deepTerms.copy(content = TERMS), deepTerms.copy(content = ID_BASE)),
                "after a stop" to segment(4, STOP, rows),
                "after an unknown critical type" to segment(4, Clear(64, "80", "80", critical = true), rows),
                "after an unknown noncritical type" to segment(4, Clear(64, "80", "80", critical = false), rows),
                // A frame of an unknown type whose transparent flag is no boolean stops no fold (P2-59).
                "after an unknown type without its flags" to segment(4, Clear(64, "80", "80", critical = true, transparent = 0), rows),
                "broken link" to segment(3, rows.copy(broken = true)),
                "healed link" to segment(3, rows.copy(broken = true), quad),
                "keys" to segment(3, Clear(17, "820100", "8281${chain(1100)}")),
                "newer value" to segment(4, Clear(2, QUADS, NEWER_ROWS)),
                "malformed content" to segment(4, Clear(2, "820100", NEWER_ROWS)),
                "compressed" to segment(3, rows.copy(compressed = true)),
                // The placement of a certification is judged before its payload (P11 1.1 step 1).
                "misplaced certification" to segment(3, certification),
                "certification after a frame" to segment(3, quad) + segment(3, quad, certification),
                "placed certification" to segment(3, quad) + segment(3, certification),
                // The interval of a summary is judged before its payload (P5-23a).
                "summary of no frame" to segment(3, quad, summary.copy(content = "820000")),
                "summary of a later frame" to segment(3, quad, summary.copy(content = "820002")),
                "summary from a later frame" to segment(4, quad, summary.copy(content = "820201")),
                "summary of a covered frame" to segment(3, quad, summary.copy(payload = "81$SEED_ENTRY"), summary),
                "summary after a refused one" to segment(3, quad, summary, summary),
                // The interval of a source index is judged before its payload (P5-23g).
                "source index of no frame" to segment(3, SOURCE_INDEX),
                "source index" to segment(3, quad, SOURCE_INDEX),
                "source index of a newer family" to segment(4, quad, SOURCE_INDEX.copy(content = "850901010001")),
                "summary after a covered frame" to segment(3, quad, summary.copy(payload = "81$SEED_ENTRY"), summary.copy(content = "820101")),
            )
        for ((label, data) in files) {
            for (file in results(data)) assertEquals(read(file), inspected(data), label)
        }
        // A summary that the reader refuses for its envelope leaves its interval open. The inspection reports no fault of the
        // envelope of a shallow frame of this type, so only the second summary is compared.
        val refused = segment(3, quad, summary.copy(payload = "81$SEED_ENTRY", critical = true), summary)
        for (file in results(refused)) assertEquals(read(file).last(), inspected(refused).last(), "summary after a critical one")
    }

    @Test
    fun aDeepFrameReportsTheFirstViolationOfItsRules() {
        val quad = Clear(2, QUADS, ONE_QUAD)
        val keys = Clear(17, "820100", "8281${chain(1100)}")
        val certification = Clear(20, "80", chain(1100))
        val summary = Clear(22, "820001", "8180${chain(1100)}")
        fun summarized(frame: Clear) = segment(3, quad, frame)
        fun certified(frame: Clear) = segment(3, quad) + segment(3, frame)
        fun signed(algorithm: Int) = listOf(listOf(algorithm, ByteArray(32), ByteArray(1)))
        // No rule of its part judges a frame that breaks a field rule, so the refusal stands beside the first field rule in the
        // order of the elements (P1 3.1).
        val refused =
            listOf(
                Triple("critical summary", summarized(summary.copy(critical = true)), "forbidden_combination"),
                Triple("critical summary of no frame", summarized(summary.copy(content = "820000", critical = true)), "forbidden_combination"),
                Triple("critical summary without a flag", summarized(summary.copy(critical = true, transparent = 0)), "forbidden_combination"),
                Triple("transparent summary", summarized(summary.copy(transparent = true)), "forbidden_combination"),
                Triple("summary without a flag", summarized(summary.copy(transparent = 0)), "wrong_type"),
                Triple("summary of an empty content", summarized(summary.copy(content = "80")), "wrong_length"),
                Triple("summary of a short content", summarized(summary.copy(content = "8100")), "wrong_length"),
                Triple("critical certification", certified(certification.copy(critical = true)), "forbidden_combination"),
                Triple("compressed certification", certified(certification.copy(compressed = true)), "forbidden_combination"),
                Triple("certification of a long content", certified(certification.copy(content = "8100")), "wrong_length"),
                Triple("signed certification", certified(certification.copy(signatures = signed(2))), "forbidden_combination"),
                Triple("long certification of an unknown signature", certified(certification.copy(content = "8100", signatures = signed(9))), "wrong_length"),
                Triple("critical keys", segment(3, keys.copy(critical = true)), "forbidden_combination"),
            )
        for ((label, data, reason) in refused) settles(label, data, listOf("unchecked", true, reason))
        // The storage of a keys frame and the sum of its counts are judged before its payload (P8-59).
        settles("keys", segment(3, keys), listOf("verified", false, "wrong_length"))
        settles("keys of no entry", segment(3, keys.copy(content = "820000")), listOf("verified", false, "out_of_range"))
        settles("compressed keys", segment(3, keys.copy(compressed = true)), listOf("verified", false, "forbidden_combination"))
        settles("compressed keys of no entry", segment(3, keys.copy(content = "820000", compressed = true)), listOf("verified", false, "forbidden_combination"))
    }

    /** Requires [want] of the last frame of [data], from a read under both accesses and from an inspection. */
    private fun settles(label: String, data: ByteArray, want: List<Any?>) {
        for (file in results(data)) assertEquals(want, read(file).last(), "$label, read")
        assertEquals(want, inspected(data).last(), "$label, inspection")
    }

    /** The payload state, whether the depth is refused, and the malformed reason of each frame of an inspection. */
    private fun inspected(data: ByteArray): List<List<Any?>> =
        (inspectWire(data, registryVersion = 3uL) as WireInspection.VersionTwo).events.toList()
            .filterIsInstance<WireEvent.Item>().filter { it.kind == InspectedKind.FRAME }.map { item ->
                val payload = checkNotNull(item.payload)
                listOf(payload.state.name.lowercase(), payload.reason == "nesting_depth", item.problem)
            }

    /** The same values of each frame of a read. */
    private fun read(file: FileResult): List<List<Any?>> =
        file.segments.flatMap { it.frames }.map { frame ->
            val found = outcome(frame)
            val reason = found.findings.firstOrNull { it.startsWith("malformed_value/") }?.substringAfter('/')
            listOf(found.payload, DEPTH in found.findings, reason)
        }

    @Test
    fun anUnknownValueOfAContentRecordIsReportedAfterTheLink() {
        // The item step reports the type of an envelope, and the content step a value of a record or a payload (P7 1.4, R4 and R11).
        fun healed(vararg findings: String) = Outcome("verified", "unknown_frame_type", findings.toList())
        val quad = Clear(2, QUADS, ONE_QUAD)
        val index = Clear(25, "8600" + "8103" + "8201$ZERO" + "010101", "80", broken = true)
        check("string index", segment(4, index, quad), 0, healed("healed_link", UNKNOWN_TYPE))
        val summary = Clear(22, "820001", "81820900", broken = true)
        check("summary", segment(4, quad, summary, quad), 1, healed("healed_link", UNKNOWN_TYPE))
        check("envelope", segment(4, Clear(64, "80", "80", critical = false, broken = true), quad), 0, healed(UNKNOWN_TYPE, "healed_link"))
    }

    @Test
    fun aLinkedSourceIndexIsJudgedBeforeItsDepth() {
        val quad = Clear(2, QUADS, ONE_QUAD)
        // The interval is judged before the payload, and the arity of the first group before the refused depth (P5-23g).
        check("interval", segment(3, SOURCE_INDEX), 0, malformed("out_of_range"))
        check("group", segment(3, quad, SOURCE_INDEX), 1, malformed("wrong_length"))
        // A family of a newer version is no failure, so the refusal stands.
        check("newer family", segment(4, quad, SOURCE_INDEX.copy(content = "850901010001")), 1, refused())
    }

    @Test
    fun aWriterRefusesAnItemDeeperThanTheBound() {
        fun nested(levels: Int): Any = (0 until levels).fold(0 as Any) { value, _ -> listOf(value) }
        val writer = SegmentWriter()
        // The content record stands at depth 2, and a payload is a root of its own (P1-120).
        assertFailsWith<IllegalArgumentException> { writer.append(6uL, listOf(nested(1023)), unhex("80")) }
        assertFailsWith<IllegalArgumentException> { writer.append(6uL, listOf(1), unhex(DEEP)) }
        writer.append(6uL, listOf(1), unhex(DEEP.replace(BLANK, "820100")))
    }

    private companion object {
        const val DEPTH = "exceeds_capacity/nesting_depth"
        const val FORBIDDEN = "malformed_value/forbidden_combination"
        const val UNKNOWN_TYPE = "unknown_enumeration_value/unknown_frame_type"
        val CODES = FINDING_CODES.entries.associate { it.value to it.key }
        val REASONS = REASON_CODES.entries.associate { it.value to it.key }
        val FOLDED = Outcome("verified", null, emptyList())

        val ZERO = "5820" + "00".repeat(32)
        val BLANK = "820282${ZERO}4162"
        val KEY_ID = ByteArray(32).also { it[0] = 1 }
        val SEGMENT_KEY = ByteArray(32).also { it[0] = 2 }

        /** The arrays that put the final `0` at depth 1025 below a parent at depth 2. */
        val CHAIN = chain(1023)

        /** One binding of a triple nested through its objects, whose deepest item stands at depth 1025. */
        val DEEP = "8182" + "820383820100820100".repeat(510) + BLANK + "8202" + ZERO

        /**
         * A suppression entry that hides one binding of a triple nested [levels] times through its objects. The binding holds
         * its term at depth 4, so the innermost blank node ends at depth 1024 for 508 levels.
         */
        fun hidden(levels: Int): String =
            "81820882" + "820383820100820100".repeat(levels) + "820383" + BLANK + "820100820100" + "8202" + ZERO

        // The content record and the payload of a rows frame of one quad, and payloads with an item at depth 1025: after a
        // graph run that is an empty array, and after a graph tag that only a newer registry version can hold.
        const val QUADS = "820101"
        const val ONE_QUAD = "8481828101018182020181018101"
        val SHALLOW_ROWS = "848180${CHAIN}8080"
        val NEWER_ROWS = "8481828109${CHAIN}8080"

        // The content record of a terms frame of one term at the ID 0, at the ID 1 and at the ID 7, and its payload.
        const val TERMS = "8400818201010101"
        const val NEXT_TERMS = "8401818201010101"
        const val ID_BASE = "8407818201010101"
        const val ONE_TERM = "82818401810081054575726e3a6180"

        val SOURCE_INDEX = Clear(26, "850101010001", chain(1024))

        /** A summary entry of a membership filter with one zero byte. */
        const val SEED_ENTRY = "8302018408014800000000000000004100"

        /** A frame with an order of a newer version, which stops the fold of a segment above the reader's version. */
        val STOP = Clear(2, "820901", ONE_QUAD)
        val KEYS = Clear(17, "820100", "828183${hex(cbor(KEY_ID))}014080")
        val BLOB = Clear(8, "81" + hex(cbor(unitDigest(unhex("61")))), "61")

        /** A content record of each frame type that a reader of version 3 holds. */
        val CONTENTS =
            mapOf(
                1 to TERMS, 2 to QUADS, 3 to QUADS, 4 to QUADS, 5 to "8101", 6 to "8101", 7 to "8101",
                8 to "81$ZERO", 9 to "82${ZERO}8101", 10 to "84${ZERO}05810102", 11 to "83${ZERO}0501",
                12 to "838201${ZERO}058101", 13 to "820101", 14 to "8200$ZERO", 15 to "8200$ZERO", 17 to "820100",
                18 to "8200$ZERO", 19 to "80", 20 to "80", 21 to "8200$ZERO", 22 to "820001",
                23 to "8601${ZERO}828201${ZERO}01000001", 24 to "8101", 25 to "860081018201${ZERO}010101",
                26 to "850101010001", 27 to "80",
            )

        /** `levels` arrays around a scalar, which stands `levels` below the first item. */
        fun chain(levels: Int): String = "81".repeat(levels) + "00"

        fun unhex(text: String): ByteArray = HexFormat.of().parseHex(text)

        fun hex(bytes: ByteArray): String = HexFormat.of().formatHex(bytes)

        fun cbor(value: Any?): ByteArray = CborOut.encode(value)
    }
}
