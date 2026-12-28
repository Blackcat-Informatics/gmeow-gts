// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.modes.GCMSIVBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter

/**
 * The nesting bound of P1 section 6.3a through [readResult]: the wire stop of P7 section 3.1, the refusal of a decoded payload,
 * the typed failures and content values that stand before the refusal point, and the refusal of a frame whose content is not
 * interpreted, in clear and sealed frames, compared with the complete recorded reads of the corpus.
 */
class NestingBoundReadTest : ProfileReadCorpus() {
    private val files =
        listOf(
            "P1/delimited-deep.json",
            "P1/nesting-payload.json",
            "P1/nesting-precedence-damaged-payload.json",
            "P1/nesting-precedence-trailing-chain.json",
            "P1/nesting-precedence-shallow-broken-link-content-value-depth-refusal.json",
            "P1/nesting-precedence-shallow-broken-link-typed-failure-depth-refusal.json",
            "P1/nesting-precedence-shallow-index-typed-failure.json",
            "P1/nesting-precedence-shallow-malformed-envelope-depth-refusal.json",
            "P1/nesting-precedence-shallow-rows-typed-failure.json",
            "P1/nesting-precedence-shallow-stopped-fold-typed-failure-depth-refusal.json",
            "P1/nesting-precedence-shallow-suppression-typed-failure.json",
            "P1/nesting-precedence-shallow-terms-typed-failure.json",
            "P1/nesting-precedence-shallow-v4-unknown-cipher-typed-failure.json",
            "P1/nesting-precedence-shallow-v4-unknown-suite-typed-failure.json",
            "P1/nesting-precedence-shallow-typed-failure.json",
            "P1/nesting-precedence-shallow-unregistered-typed-failure.json",
            "P1/nesting-precedence-shallow-unsupported-version-depth-refusal.json",
            "P1/nesting-precedence-shallow-v2-content-order-typed-failure.json",
            "P1/nesting-precedence-shallow-v2-frame-type-typed-failure.json",
            "P1/nesting-precedence-shallow-v2-graph-tag-typed-failure.json",
            "P1/nesting-precedence-shallow-v2-later-frame-type-typed-failure.json",
            "P1/nesting-precedence-shallow-v2-term-kind-typed-failure.json",
            "P1/nesting-precedence-shallow-v3-graph-tag-typed-failure.json",
            "P1/nesting-precedence-shallow-v2-later-type-depth-refusal.json",
            "P1/nesting-precedence-shallow-v4-id-base-typed-failure.json",
            "P1/nesting-precedence-shallow-v4-newer-payload-value-depth-refusal.json",
            "P1/nesting-precedence-shallow-v4-newer-content-order-unsupported-critical.json",
            "P1/nesting-wire.json",
            "P1/torn-deep.json",
            "P1/undelimitable-deep.json",
            "P3/bindings-leaf-deep.json",
            "P8/p8-nesting-depth.json",
        )

    @Test
    fun everyDepthCaseOfTheCorpusReadsAsRecorded() {
        val failures =
            files.flatMap { file ->
                cases(file).indices.mapNotNull { index ->
                    val label = cases(file)[index].jsonObject["label"]?.jsonPrimitive?.content.orEmpty()
                    judge("$file#$index:$label")?.let { "$file#$index:$label: $it" }
                }
            }
        assertEquals(emptyList(), failures)
    }

    @Test
    fun aSnapshotPayloadIsBoundedForAReaderOfVersionThreeAndKeepsAShallowTypedFailure() {
        // `[role, body]` with the body nested so that its innermost item stands at depth 1025 (P10 4.1, P1 6.3a).
        fun snapshot(role: Int) = TestSegment(3uL).also { it.put(SNAPSHOT_FRAME.toInt(), cbor(emptyList<Any>()), byteArrayOf(0x82.toByte(), role.toByte()) + CHAIN) }
        assertEquals(refusedForDepth(), read(snapshot(1))[1])
        // The role 4 is decided at byte 1, before the refused item, so its typed failure stands.
        assertEquals(malformed(UNREGISTERED_VALUE), read(snapshot(4))[1])
    }

    @Test
    fun aSummaryWhosePayloadNestsTooDeeplyIsJudgedByItsOneGrammar() {
        // `[[kind, law, X]]` with X nested past the bound after a quads frame, the one ordinary frame (P5 4.5, P1 6.3a).
        fun summary(registry: ULong, interval: List<Int>) =
            TestSegment(registry).also {
                it.put(2, QUADS_CONTENT, OK_ROWS)
                it.put(SUMMARY_FRAME.toInt(), cbor(interval), byteArrayOf(0x81.toByte(), 0x83.toByte(), 9, 1) + CHAIN)
            }
        // The kind 9 at byte 2 is no typed failure in a segment above the reader, and nothing after it is judged (P1 2.7).
        assertEquals(refusedForDepth(), read(summary(4uL, listOf(0, 1)))[2])
        // In a segment of the reader's version it is unregistered, before the refused item.
        assertEquals(malformed(UNREGISTERED_VALUE), read(summary(3uL, listOf(0, 1)))[2])
        // The interval is a rule of the content record, which no payload byte decides (P5-23a).
        assertEquals(malformed(OUT_OF_RANGE), read(summary(4uL, listOf(5, 1)))[2])
    }

    @Test
    fun aSealedTermsFrameIsJudgedAtTheTermCountOfTheFoldAfterATermsFrameWithAMalformedEnvelope() {
        // The clear terms frame fails a field rule and still reserves its one ID (P3-6), so the sealed frame's id_base 1 is
        // the running count: no value of its content record decides it, and its payload is refused for depth.
        val segment = TestSegment(4uL)
        segment.put(TERMS, cbor(listOf(0, listOf(listOf(1, 1)), 1, 1)), byteArrayOf(0x80.toByte()), critical = false)
        segment.keys()
        segment.seal(segment.innerRecord(TERMS, cbor(listOf(1, listOf(listOf(1, 1)), 1, 1)), DEEP_TERMS))
        assertEquals(refusedForDepth(), read(segment)[3])
    }

    @Test
    fun aSealedSnapshotInASegmentAboveTheReaderIsNoUnknownNewerType() {
        // A reader of version 3 holds the inner type 11 (P8 6.8): it does not stop the fold as an unknown type would.
        val segment = TestSegment(4uL)
        segment.keys()
        segment.seal(segment.innerRecord(11, byteArrayOf(0x80.toByte()), byteArrayOf(0x82.toByte(), 1, 0x80.toByte())))
        assertEquals(malformed(UNREGISTERED_VALUE), read(segment)[2])
    }

    @Test
    fun aDeepInnerRecordWhosePayloadIsNoByteStringIsWrongType() {
        // The payload field holds the chain: its first head is an array where `bytes` is expected (P1 1.4).
        val record = innerFields(QUADS_CONTENT) + STORED_PLAIN + CHAIN
        assertEquals(malformed(WRONG_TYPE), read(sealedSegment(3uL, record))[2])
    }

    @Test
    fun theContentShapeOfAnInnerRecordIsJudgedBeforeItsDeepPayload() {
        // P8-32 judges the shape of the content record of the suppression type at step 8: `9` is no record.
        val deep = sealedSegment(4uL, TestSegment(4uL).innerRecord(7, cbor(9), byteArrayOf(0x81.toByte()) + CHAIN))
        assertEquals(malformed(WRONG_TYPE), read(deep)[2])
    }

    @Test
    fun aDeepInnerRecordWithAnEmptyStorageIsWrongLength() {
        // `sealed_storage` written as the empty array has no tag to read (P1 1.4).
        val record = innerFields(QUADS_CONTENT) + byteArrayOf(0x80.toByte()) + CHAIN
        assertEquals(malformed(WRONG_LENGTH), read(sealedSegment(3uL, record))[2])
    }

    @Test
    fun aStorageTagAboveTheReaderIsAnUnknownCodecAtStepNine() {
        // In a segment above the reader's version the tag 5 is judged at step 9 (P8-32): a record refused for depth
        // at step 8 never reaches it, and a shallow record gives `unknown_codec`.
        val deep = innerFields(QUADS_CONTENT) + byteArrayOf(0x82.toByte(), 5) + CHAIN
        assertEquals(refusedForDepth(), read(sealedSegment(4uL, deep))[2])
        val segment = TestSegment(4uL)
        segment.keys()
        segment.seal(segment.innerRecord(2, QUADS_CONTENT, OK_ROWS, storage = byteArrayOf(0x81.toByte(), 5)))
        assertEquals("payload=3 fold=3,$UNKNOWN_CODEC_OPAQUE findings=$UNKNOWN_ENUMERATION/$UNKNOWN_CODEC", read(segment)[2])
    }

    @Test
    fun aFieldRuleFindingKeepsTheDepthRefusalAfterAStoppedFold() {
        // The quads frame type 2 is critical: `false` fails a field rule, so no rule of the part is judged and the refusal
        // stands beside the finding, after the fold stopped at the order 9 that the reader does not know.
        val segment = TestSegment(4uL)
        segment.put(2, cbor(listOf(9, 1)), OK_ROWS)
        segment.put(2, cbor(listOf(1, 1)), SHALLOW_ROWS, critical = false)
        assertEquals("payload=3 fold=3,$MALFORMED_OPAQUE findings=$MALFORMED/$FORBIDDEN_COMBINATION $EXCEEDS/$NESTING_DEPTH", read(segment)[2])
    }

    @Test
    fun aReferenceToAPayloadRefusedForDepthHasNoFindingOfItsOwn() {
        // P1-40c: the reference takes the target's `unchecked` state and reason; the target's finding identifies the refusal.
        val segment = TestSegment(4uL)
        segment.put(2, cbor(listOf(1, 1)), DEEP_ROWS)
        segment.put(2, cbor(listOf(1, 1)), DEEP_ROWS, referenceToFirst = true)
        val frames = read(segment)
        assertEquals(refusedForDepth(), frames[1])
        assertEquals("payload=3 fold=3,$EXCEEDS_OPAQUE findings=", frames[2])
    }

    @Test
    fun anIndexFrameOfASealedSegmentHasItsForbiddenCombinationAndNoDepthRefusal() {
        // P8-28 is judged in the content phase and no payload byte decides it, so it stands before the refusal.
        val segment = TestSegment(4uL)
        segment.keys()
        segment.put(15, cbor(listOf(1, ByteArray(32))), byteArrayOf(0x86.toByte(), 0x81.toByte(), 0x82.toByte(), 9) + CHAIN)
        assertEquals(malformed(FORBIDDEN_COMBINATION), read(segment)[2])
    }

    @Test
    fun aSealedFrameAfterAStoppedFoldIsNotOpened() {
        // The order 9 of a quads frame stops the fold (R11), so the sealed frame after it is `stopped` and its deep inner
        // payload is never decoded.
        val segment = TestSegment(4uL)
        segment.keys()
        segment.put(2, cbor(listOf(9, 1)), OK_ROWS)
        segment.seal(segment.innerRecord(2, QUADS_CONTENT, DEEP_ROWS))
        assertEquals("payload=1 fold=3,$STOPPED_OPAQUE findings=", read(segment)[3])
    }

    private fun refusedForDepth() = "payload=3 fold=3,$EXCEEDS_OPAQUE findings=$EXCEEDS/$NESTING_DEPTH"

    private fun malformed(reason: Int) = "payload=1 fold=3,$MALFORMED_OPAQUE findings=$MALFORMED/$reason"

    /** The fields of a `sealed_inner` of the quads type before its storage, with an empty decoded payload's length and digest. */
    private fun innerFields(content: ByteArray): ByteArray =
        byteArrayOf(0x86.toByte(), 2) + content + cbor(0) + cbor(payloadDigest(ByteArray(0)))

    private fun sealedSegment(registry: ULong, record: ByteArray): TestSegment =
        TestSegment(registry).also {
            it.keys()
            it.seal(record)
        }

    /** The position and outcome of each frame of the first segment of the read: payload state, fold and findings. */
    private fun read(segment: TestSegment): Map<Int, String> {
        val run = ReadRun(sealingInput = SealingInput(listOf(SegmentKey(ByteString(KEY_ID), ByteString(SEGMENT_KEY))), emptyList()))
        val outcome = readResult(segment.finish(), ContentCapacity(), ReadDeclaration(readers = SECOND_ONLY, registryVersion = 3), run)
        val record = Cbor((outcome as ResultOutcome.Record).encoding).array().first
        val first = ((record[6] as List<*>)[1] as List<*>)[0] as List<*>
        return (first[16] as List<*>).associate { item ->
            val frame = item as List<*>
            val findings =
                (frame.last() as List<*>).joinToString(" ") { entry ->
                    val finding = entry as List<*>
                    val detail = finding[1] as List<*>
                    "${finding[0]}/${if (detail.size > 1) detail[1] else "-"}"
                }
            (frame[0] as ULong).toInt() to "payload=${(frame[5] as List<*>)[0]} fold=${(frame[8] as List<*>).joinToString(",")} findings=$findings"
        }
    }

    /** One segment of the version given, written frame by frame with its links and closed by a commit (P1 3.1, P5). */
    private class TestSegment(registry: ULong) {
        // The opener of registry version 3 with its version field, the fourth octet, set to [registry] (P1 2.1).
        private val header = encodeHeader(Header()).also {
            check(it[3] == 3.toByte())
            it[3] = registry.toByte()
        }
        private val opener = checkNotNull(decodeHeader(WireBytes.of(header), 0, registry).identifier).bytes
        private var data = header
        private var head = opener
        private val range = RangeAccumulator(opener)
        private var ordinal = 0

        fun put(
            frameType: Int,
            content: ByteArray,
            payload: ByteArray,
            critical: Boolean = frameType < COMMIT || frameType == SEALED,
            referenceToFirst: Boolean = false,
        ) {
            // A `stored_reference` to the first frame stores no payload bytes (P1-40c).
            val storage = if (referenceToFirst) byteArrayOf(0x82.toByte(), 3, 0) else STORED_PLAIN
            val stored = if (referenceToFirst) ByteArray(0) else payload
            val fields = cbor(frameType) + cbor(critical) + cbor(false) + content + cbor(payload.size) + cbor(payloadDigest(payload))
            val identifier = frameIdentifier(head, fields)
            data += byteArrayOf(0x8b.toByte(), 2) + fields + storage + cbor(stored) + cbor(identifier) + byteArrayOf(0x80.toByte())
            head = identifier
            range.append(identifier)
            ordinal++
        }

        /** A keys frame that installs the one key entry of the test key (P8 4.3). */
        fun keys() = put(KEYS, cbor(listOf(1, 0)), cbor(listOf(listOf(listOf(KEY_ID, 1, CONTEXT)), emptyList<Any>())))

        fun innerRecord(innerType: Int, content: ByteArray, payload: ByteArray, storage: ByteArray = STORED_PLAIN): ByteArray =
            byteArrayOf(0x86.toByte()) + cbor(innerType) + content + cbor(payload.size) + cbor(payloadDigest(payload)) + storage + cbor(payload)

        /** A sealed frame under key entry 0 whose plaintext is [record], padded (P8 6.5, 7.2). */
        fun seal(record: ByteArray) {
            val padded = record.copyOf(padme(record.size))
            val associated = cbor(listOf(opener, KEY_ID, CONTEXT, 0, ordinal))
            val (aead, commitment) = deriveSealKeys(SEGMENT_KEY)
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(commitment, "HmacSHA256"))
            mac.update(associated)
            mac.update(padded)
            val sv = mac.doFinal()
            val cipher = GCMSIVBlockCipher(AESEngine.newInstance())
            cipher.init(true, AEADParameters(KeyParameter(aead), 128, sv.copyOfRange(0, 12), associated))
            val out = ByteArray(cipher.getOutputSize(padded.size))
            val written = cipher.processBytes(padded, 0, padded.size, out, 0)
            put(SEALED, cbor(listOf(0, ordinal, sv)), out.copyOf(written + cipher.doFinal(out, written)))
        }

        fun finish(): ByteArray {
            val root = range.root()
            put(COMMIT, cbor(listOf(root.count - 1uL, root.digest)), ByteArray(0))
            return data
        }
    }

    private companion object {
        const val TERMS = 1
        const val COMMIT = 14
        const val KEYS = 17
        const val SEALED = 18

        // Finding codes, reason codes and opaque reasons of the read result (P7).
        const val UNKNOWN_ENUMERATION = 5
        const val MALFORMED = 7
        const val EXCEEDS = 20
        const val WRONG_TYPE = 4
        const val WRONG_LENGTH = 5
        const val OUT_OF_RANGE = 6
        const val UNREGISTERED_VALUE = 7
        const val FORBIDDEN_COMBINATION = 10
        const val UNKNOWN_CODEC = 1
        const val NESTING_DEPTH = 100
        const val MALFORMED_OPAQUE = 2
        const val EXCEEDS_OPAQUE = 7
        const val UNKNOWN_CODEC_OPAQUE = 8
        const val STOPPED_OPAQUE = 5

        val KEY_ID = ByteArray(32) { 0x11 }
        val SEGMENT_KEY = ByteArray(32) { it.toByte() }
        val CONTEXT = ByteArray(32) { 0x22 }
        val STORED_PLAIN = byteArrayOf(0x81.toByte(), 1)

        /** Arrays that put the final `0` at depth 1025 below a parent at depth 2 or above. */
        val CHAIN = ByteArray(1023) { 0x81.toByte() } + byteArrayOf(0)

        /** `[order 1, row_count 1]` of a quads frame (P3). */
        val QUADS_CONTENT = cbor(listOf(1, 1))
        val OK_ROWS = java.util.HexFormat.of().parseHex("8481828101018182020181018101")

        /** A rows payload whose graph run is an empty array before the chain. */
        val SHALLOW_ROWS = byteArrayOf(0x84.toByte(), 0x81.toByte(), 0x80.toByte()) + CHAIN + byteArrayOf(0x80.toByte(), 0x80.toByte())

        /** A rows payload whose graph tag 3 a reader of version 3 does not hold in a segment of version 4, before the chain. */
        val DEEP_ROWS = byteArrayOf(0x84.toByte(), 0x81.toByte(), 0x82.toByte(), 0x81.toByte(), 3) + CHAIN + byteArrayOf(0x80.toByte(), 0x80.toByte())

        /** A terms payload whose block kind 99 a reader of version 3 does not hold in a segment of version 4, before the chain. */
        val DEEP_TERMS = byteArrayOf(0x82.toByte(), 0x81.toByte(), 0x82.toByte(), 0x18, 0x63) + CHAIN

        fun cbor(value: Any?): ByteArray = CborOut.encode(value)
    }
}
