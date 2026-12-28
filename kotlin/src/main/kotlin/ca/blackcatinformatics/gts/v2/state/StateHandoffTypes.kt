// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.state

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.v2.read.ContentCapacity
import ca.blackcatinformatics.gts.v2.read.ContentRead
import ca.blackcatinformatics.gts.v2.read.HeldKey
import ca.blackcatinformatics.gts.v2.read.SegmentKey
import java.math.BigInteger

/* The inputs, the charges and the outcome of the verification of a checkpoint and handoff (P12 section 10). */

/** The P12-2 ceilings of one verification pass. */
@Suppress("LongParameterList")
data class HandoffLimits(
    /** Bytes of an immutable prefix that a pass reads. */
    val inputBytes: Long = 1_048_576,
    /** Decoded bytes of the assets that a pass resolves. */
    val decodedBytes: Long = 4_194_304,
    /** Pages that a pass counts. */
    val pages: Long = 64,
    /** Schema fields, and field elements, that a pass validates. */
    val fields: Long = 128,
    /** Bindings and asset names that a pass resolves. */
    val references: Long = 256,
    /** Bytes hashed. */
    val bytesHashed: Long = 16_777_216,
    /** Cryptographic operations. */
    val cryptographicOperations: Long = 1024,
    /** Working bytes written. */
    val bytesWritten: Long = 1_048_576,
    /** Working bytes read during recovery. */
    val recoveryBytes: Long = 1_048_576,
)

/** The charges of the pass that are not metered by the [Meter]. */
enum class WorkItem(val label: String) {
    INPUT_BYTES("input_bytes"),
    DECODED_BYTES("decoded_bytes"),
    PAGES("pages"),
    FIELDS("fields"),
    REFERENCES("references"),
}

/** Charges in procedure order. A refused charge throws [CapacityExceeded]. */
class Work(val limits: HandoffLimits) {
    val meter = Meter(Resources(limits.recoveryBytes, limits.bytesWritten, limits.bytesHashed, limits.cryptographicOperations))
    private val counts = LongArray(WorkItem.entries.size)

    fun used(item: WorkItem): Long = counts[item.ordinal]

    fun debit(item: WorkItem, count: Long) {
        val total = used(item) + count
        val ceiling =
            when (item) {
                WorkItem.INPUT_BYTES -> limits.inputBytes
                WorkItem.DECODED_BYTES -> limits.decodedBytes
                WorkItem.PAGES -> limits.pages
                WorkItem.FIELDS -> limits.fields
                WorkItem.REFERENCES -> limits.references
            }
        if (total > ceiling) throw CapacityExceeded(item.label, total)
        counts[item.ordinal] = total
    }

    /** Charges each schema field to the pass. No other charge applies. */
    fun fieldsDebit(): (String, Long) -> Unit = { resource, count -> if (resource == "fields") debit(WorkItem.FIELDS, count) }

    fun totals(): Map<String, Long> =
        linkedMapOf(
            "input_bytes" to used(WorkItem.INPUT_BYTES),
            "decoded_bytes" to used(WorkItem.DECODED_BYTES),
            "pages" to used(WorkItem.PAGES),
            "fields" to used(WorkItem.FIELDS),
            "references" to used(WorkItem.REFERENCES),
            "bytes_hashed" to meter.hashed,
            "cryptographic_operations" to meter.crypto,
            "bytes_written" to meter.write,
            "recovery_bytes" to meter.read,
        )
}

/** Counts the reservations that precede each use of a secret. */
internal class CountingLedger(private val inner: KeyLedger) : KeyLedger {
    var uses: Long = 0
        private set

    override fun reserveEncryptions(count: Long) {
        inner.reserveEncryptions(count)
        uses += count
    }

    override fun reserveFailedOpen() {
        inner.reserveFailedOpen()
        uses += 1
    }

    override fun releaseSuccessfulOpen() = inner.releaseSuccessfulOpen()
}

/** The admitted extent, identifier and generation of one slot. */
data class SlotListing(val offset: Int, val length: Int, val identifier: ByteString, val generation: ULong)

/**
 * Independently admitted facts about one working file. Each key of `assets` names its member by `namespace` followed
 * by the key, as an IRI.
 */
@Suppress("LongParameterList")
data class FileAdmission(
    val release: ByteString,
    val length: Int,
    val immutableLength: Int,
    val segmentKey: SegmentKey,
    val pageKey: Protection,
    val epoch: ULong,
    val generation: ULong,
    val predecessor: Pair<Pin, Pin>,
    val assets: Map<String, Pin>,
    val slots: List<SlotListing>,
    val terminalCommit: ByteString,
    val selectedImage: Pin,
    val manifest: Pin,
    val namespace: String,
)

/** The publisher's P6 key and the key identifiers trusted for both releases. */
class Trust(val key: HeldKey, val trusted: Set<ByteString>)

/** Copies an old value, or publishes it as an asset and stores its digest. */
class FieldMap(val source: ULong, val target: ULong, val publish: String? = null)

/** What the authorized caller can see or fetch, by P4 name digest. */
class View(
    val hidden: Set<ByteString> = emptySet(),
    val omitted: Set<ByteString> = emptySet(),
    val denied: Set<ByteString> = emptySet(),
)

/**
 * Returns the request body that each recovered decision commits to, in the order of [State.decisions]. The
 * application defines the request grammar and the invocation identifiers, and throws [InvalidState] for a decision
 * whose generation or invocation it does not accept.
 */
fun interface History {
    fun requests(layout: Layout, state: State): List<ByteArray>
}

/** A trusted head: the instance, epoch, generation and frozen manifest that an independent witness holds. */
class Head(val instance: ByteString, val epoch: ULong, val generation: ULong, val manifest: Pin) {
    init {
        octets(instance)
    }

    /** `current`, `stale`, `unknown` or `invalid`: how this head stands against the trusted `current` head. */
    fun compare(current: Head?): String {
        if (current == null) return "unknown"
        if (instance != current.instance) return "invalid"
        val here = epoch to generation
        val there = current.epoch to current.generation
        if (here != there) {
            val earlier = here.first < there.first || (here.first == there.first && here.second < there.second)
            return if (earlier) "stale" else "unknown"
        }
        return if (manifest == current.manifest) "current" else "invalid"
    }
}

/** One working file and the facts that its caller admitted about it. */
class HandoffFile(val storage: Storage, val admission: FileAdmission)

/**
 * What the procedure leaves to the host: the trust, the independently trusted heads, the authorized mapping and
 * view, the application's history and the ceilings. `head` is the trusted head of the source. Only `successorHead`,
 * a separate trusted head of the candidate, can make the candidate current. `effects` counts the dependent effects
 * that wait on a switch to the candidate.
 */
@Suppress("LongParameterList")
class HandoffTerms(
    val trust: Trust,
    val head: Head?,
    val mapping: List<FieldMap>?,
    val history: History?,
    val capacity: ContentCapacity = ContentCapacity(),
    val limits: HandoffLimits = HandoffLimits(),
    val view: View = View(),
    val successorHead: Head? = null,
    val effects: Long = 0,
)

/** Each constituent outcome. A field stays null when its check never ran. */
class Handoff {
    var sourceAdmitted = false
    var successorAdmitted = false
    var source: String? = null
    var continuation: String? = null
    var mapping: String? = null
    var completeness: String? = null
    var keyRotation: String? = null
    var initialization: String? = null
    var successorFreshness: String? = null
    var selectedBank: Pair<BigInteger, BigInteger>? = null

    /**
     * True only when the whole handoff verified through the candidate's initialization: the source is admitted,
     * frozen to its admitted pins and current, and the continuation, key rotation, mapping and both candidate banks
     * hold. A refused check, a capacity exit or an uncertainty leaves it false. The candidate's own currency gates
     * only `dependentEffects`.
     */
    var export = false
    var status = "complete"
    var capacity: Pair<String, Long>? = null
    var keyUses: Long = 0
    var dependentEffects: Long = 0
    var guestInvocations: Long = 0
    var workingBytesWritten: Long = 0
    var charges: Map<String, Long> = emptyMap()

    /** The observation of the source: the frozen image and its manifest. */
    var frozen: FrozenBlobs? = null
    var sourceAssets: Map<Pin, ByteArray> = emptyMap()

    /** Protected payload bytes and successful opens of the source selection. */
    var selectionOpens: Pair<Long, Long> = 0L to 0L

    /** Protected payload bytes and successful opens of the candidate's two banks. */
    var candidateOpens: Pair<Long, Long> = 0L to 0L
}

/** The folded immutable prefix of one release, its resolved assets and the completeness of those assets. */
internal class AdmittedRelease(val read: ContentRead, val assets: Map<Pin, ByteArray>, val completeness: String)
