// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/**
 * The outer `read_result` record of a read (P7 1.1): `[readers, registry_version, profiles, capacity, marks, inputs,
 * file]`. The reader's capacity and the `file_result` are the engine's own. The other five elements are what the caller
 * of the read declares, held by [ReadDeclaration].
 */

/** The `readers_claim` of P2: a reader of the second generation only. */
const val SECOND_ONLY = 1

/** The `readers_claim` of P2: a reader of both generations. */
const val FIRST_AND_SECOND = 2

private val REGISTRY_VERSIONS = setOf(1, 2, 3)


/**
 * The elements of a `read_result` that the caller of a read declares (P7 1.1).
 *
 * - `readers`: [SECOND_ONLY] or [FIRST_AND_SECOND]. A reader of both generations reads a first-generation file; the
 *   typed file result of one is not built here.
 * - `registryVersion`: the reader declaration under P2 section 3. Values 1 and 2 describe historical comparisons.
 * - `profiles`: the `profile_checks` pairs `(profile, checks)` the reader implements, ascending by profile and
 *   without repeats.
 * - `marks`: the `limits` of the reader's input, or null for a reader that honours no mark (P7 2.1).
 * - `trustedKeys` and `heldKeys`: the verifier inputs of P6 3.3 as the caller offers them; the record states them as
 *   the sets they are (P7-38).
 *
 * The defaults are what [readResult] runs: both generations, registry version 3, no profile, no mark and no key.
 * Throws [IllegalArgumentException] for a value outside those ranges.
 */
data class ReadDeclaration(
    val readers: Int = FIRST_AND_SECOND,
    val registryVersion: Int = DEFAULT_READER_REGISTRY.toInt(),
    val profiles: List<Pair<ULong, ULong>> = emptyList(),
    val marks: MarkLimits? = null,
    val trustedKeys: List<ByteArray> = emptyList(),
    val heldKeys: List<HeldKey> = emptyList(),
) {
    init {
        require(readers == SECOND_ONLY || readers == FIRST_AND_SECOND) { "readers $readers is not a readers_claim of P2" }
        require(registryVersion in REGISTRY_VERSIONS) { "registry_version $registryVersion is not implemented" }
        require(profiles.zipWithNext().all { (a, b) -> a.first < b.first }) { "profiles must ascend by profile and not repeat" }
    }
}

/**
 * The inputs of a read that the `read_result` record does not state: the reference encoder, the sealing input, the
 * signal and the failed read, which the record states by its finding `read_failed` (P7 1.1).
 */
data class ReadRun(
    val holdsReferenceEncoder: Boolean = false,
    val sealingInput: SealingInput? = null,
    val signalled: Boolean = false,
    val readFailure: ReadFailure? = null,
    val cancelled: (() -> Boolean)? = null,
)

/** What a [readResult] ended with: the encoded `read_stopped`, or the encoded seven-element `read_result` record. */
sealed interface ResultOutcome {
    /** The deterministic encoding of the `read_stopped` that ended the read (P7 1.1, 2.2). */
    class Stopped @JvmOverloads constructor(val encoding: ByteArray, val child: NestedStop? = null) : ResultOutcome

    /** The deterministic encoding of the `read_result` record of a completed read. */
    class Record(val view: WireBytes, val nestedResults: List<NestedResult> = emptyList()) : ResultOutcome {
        constructor(encoding: ByteArray, nestedResults: List<NestedResult> = emptyList()) : this(WireBytes.of(encoding), nestedResults)
        val encoding: ByteArray get() = view.toByteArray()
    }
}

/** Returns the `capacity` record of P7 1.1: ten counts, then the `access` of the read. */
private fun capacityRecord(capacity: ContentCapacity): List<Any?> =
    listOf(
        capacity.storedBytesPerFrame,
        capacity.decodedBytesPerFrame,
        capacity.labellingUnits,
        capacity.cryptographicUnits,
        capacity.labelledLines,
        capacity.decodedBytesPerRead,
        capacity.itemsPerRead,
        capacity.rebuiltBytesPerRead,
        capacity.formedBytesPerRead,
        capacity.labelledBytesPerRead,
        capacity.access.code,
    )

/** Returns the `file_result` variant `first_generation` of a first-generation reader's result (P9-3). */
internal fun firstGenerationFile(result: WireBytes): List<Any?> = listOf(1, result)

internal fun readRecord(declaration: ReadDeclaration, capacity: ContentCapacity, file: Any?, keys: AdmittedKeys): List<Any?> =
    listOf(
        declaration.readers,
        declaration.registryVersion,
        declaration.profiles.map { listOf(it.first, it.second) },
        capacityRecord(capacity),
        declaration.marks?.let { listOf(2, it.values()) } ?: listOf(1),
        keys.record(),
        file,
    )

/**
 * Reads `raw` and returns the encoded seven-element `read_result` record (P7 1.1), or the encoded `read_stopped` that
 * ends the read when a debit fails or the caller's signal is observed. The read honours the `hostile` marks that
 * `declaration.marks` states (P7 2.1).
 * A first-generation file is the `first_generation` variant (P9-3).
 */
fun readResult(raw: ByteArray, capacity: ContentCapacity, declaration: ReadDeclaration = ReadDeclaration(), run: ReadRun = ReadRun()): ResultOutcome =
    readResult(WireBytes.of(raw), capacity, declaration, run)

fun readResult(raw: WireBytes, capacity: ContentCapacity, declaration: ReadDeclaration = ReadDeclaration(), run: ReadRun = ReadRun()): ResultOutcome {
    val inputs =
        ReadInputs(
            readers = declaration.readers,
            registryVersion = declaration.registryVersion,
            trustedKeys = declaration.trustedKeys,
            heldKeys = declaration.heldKeys,
            holdsReferenceEncoder = run.holdsReferenceEncoder,
            sealingInput = run.sealingInput,
            signalled = run.signalled,
            cancelled = run.cancelled,
            readFailure = run.readFailure,
            marks = declaration.marks,
            profiles = declaration.profiles,
        )
    return runRead(raw, capacity, inputs) { read ->
        when (read) {
            is TypedRead.Stopped -> ResultOutcome.Stopped(read.encoding, read.child)
            is TypedRead.Completed -> ResultOutcome.Record(CborOut.encodeView(readRecord(declaration, capacity, encodeFile(read.file), read.keys)), read.nestedResults)
            is TypedRead.FirstGeneration -> ResultOutcome.Record(CborOut.encodeView(readRecord(declaration, capacity, firstGenerationFile(read.resultView), read.keys)))
        }
    }
}
