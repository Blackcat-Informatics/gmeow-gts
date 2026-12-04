// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/** The entry point of the GTS v2 reader: the typed `file_result` of one read, deterministically encoded. */

/** What a read ended with: the encoded `read_stopped` of a refusal or a cancellation, or the encoded `file_result`. */
sealed interface ReadOutcome {
    /** The deterministic encoding of the `read_stopped` that ended the read (P7 1.1, 2.2). */
    class Stopped(val encoding: ByteArray) : ReadOutcome

    /** The deterministic encoding of the `file_result` of a completed read. */
    class Read(val fileEncoding: ByteArray, val nestedResults: List<NestedResult> = emptyList()) : ReadOutcome
}

/**
 * The inputs of a read other than the bytes and the capacity. `readers` is 1 for a first reader and 2
 * for a first-and-second reader; `registryVersion` is the registry version the reader implements, 1 or
 * 2 (P1 2.7), at which the content is read, whatever a segment header declares; `signalled` is the caller's cancellation signal, observed at
 * the first observation point; `marks` is the input `marks` (P7 2): null honours no mark, otherwise the `limits` that an applicable
 * `hostile` mark applies (P7 2.1). `readFailure` is the failed read of the input (P1 6.4), or null when no read failed:
 * the bytes at its `offset` for its `length` could not be read, and the bytes of the input from `offset` on are not
 * read, whatever bytes the caller passes.
 */
data class ReadInputs(
    val readers: Int = 2,
    val registryVersion: Int = 2,
    val trustedKeys: List<ByteArray> = emptyList(),
    val heldKeys: List<HeldKey> = emptyList(),
    val holdsReferenceEncoder: Boolean = false,
    val sealingInput: SealingInput? = null,
    val signalled: Boolean = false,
    val readFailure: ReadFailure? = null,
    val marks: MarkLimits? = null,
    val profiles: List<Pair<ULong, ULong>> = emptyList(),
) {
    init {
        require(registryVersion in 1..2) { "registry_version $registryVersion is not implemented" }
        require(profiles.zipWithNext().all { (a, b) -> a.first < b.first }) { "profiles must ascend by code without repeats" }
        require(profiles.all { (p, count) -> count in 1uL..(profileCheckCounts[p] ?: 0uL) }) { "unimplemented profile or check count" }
    }
}

/** What a read ended with before encoding: the encoded `read_stopped`, or the typed `file_result`. */
sealed interface TypedRead {
    /** The deterministic encoding of the `read_stopped` that ended the read. */
    class Stopped(val encoding: ByteArray) : TypedRead

    /** The typed `file_result` of a completed read. */
    class Completed(val file: FileResult, val keys: AdmittedKeys, val nestedResults: List<NestedResult> = emptyList()) : TypedRead

    /** The `file_result` variant `first_generation` (P9-3): the first-generation reader's result for the whole input, unchanged. */
    class FirstGeneration(val result: ByteArray, val keys: AdmittedKeys) : TypedRead
}

/**
 * Reads `raw` with `capacity` and returns its typed `file_result`, or the encoded `read_stopped` of a budget
 * refusal or cancellation. A first-generation file read by a `first_and_second` reader is the
 * [TypedRead.FirstGeneration] result of the first-generation reader (P9-3).
 */
fun readTyped(raw: ByteArray, capacity: ContentCapacity, inputs: ReadInputs): TypedRead =
    readBundle(readOneFile(raw, capacity, inputs), capacity, inputs)

internal fun ReadInputs.declaration(): ReadDeclaration =
    ReadDeclaration(readers, registryVersion, profiles, marks, trustedKeys, heldKeys)

internal fun readOneFile(raw: ByteArray, capacity: ContentCapacity, inputs: ReadInputs): BundleNode {
    // The bytes from the failed read on are unread (P1 6.4): the read is of the bytes before them.
    val failure = inputs.readFailure
    val data = if (failure != null && failure.offset < raw.size) raw.copyOf(failure.offset) else raw
    val budget = WorkBudget(capacity.labellingUnits, capacity.cryptographicUnits, if (inputs.signalled) ({ true }) else null)
    val options =
        ReadContentOptions(
            trustedKeys = inputs.trustedKeys,
            heldKeys = inputs.heldKeys,
            firstAndSecond = inputs.readers == 2,
            holdsReferenceEncoder = inputs.holdsReferenceEncoder,
            budget = budget,
            sealingInput = inputs.sealingInput,
            readerRegistry = inputs.registryVersion.toULong(),
            readFailure = failure,
            marks = inputs.marks,
        )
    val read =
        try {
            readContent(data, capacity, options)
        } catch (stopped: BudgetExhausted) {
            return BundleNode(TypedRead.Stopped(stopped.refusal.encode()))
        } catch (cancelled: ReadCancelled) {
            return BundleNode(TypedRead.Stopped(cancelled.encode()))
        }
    return if (read.wire.opening.decision == Dispatch.FIRST_GENERATION) {
        BundleNode(TypedRead.FirstGeneration(firstGenerationResult(data), read.admittedKeys), read.usage)
    } else {
        bundleNode(read, fileResult(read, data, capacity, inputs.profiles), capacity, inputs)
    }
}

/**
 * Reads `raw` with `capacity` and returns its encoded `file_result`, or the encoded `read_stopped`
 * of a budget refusal or cancellation. A first-generation file is `[1, result]` (P9-3).
 */
fun readFile(raw: ByteArray, capacity: ContentCapacity, inputs: ReadInputs): ReadOutcome =
    when (val read = readTyped(raw, capacity, inputs)) {
        is TypedRead.Stopped -> ReadOutcome.Stopped(read.encoding)
        is TypedRead.Completed -> ReadOutcome.Read(CborOut.encode(encodeFile(read.file)), read.nestedResults)
        is TypedRead.FirstGeneration -> ReadOutcome.Read(CborOut.encode(firstGenerationFile(read.result)))
    }
