// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.WireBytes

/** The entry point of the GTS v2 reader: the typed `file_result` of one read, deterministically encoded. */

/** What a read ended with: the encoded `read_stopped` of a refusal or a cancellation, or the encoded `file_result`. */
sealed interface ReadOutcome {
    /** The deterministic encoding of the `read_stopped` that ended the read (P7 1.1, 2.2). */
    class Stopped @JvmOverloads constructor(val encoding: ByteArray, val child: NestedStop? = null) : ReadOutcome

    /** The deterministic encoding of the `file_result` of a completed read. */
    class Read(val fileView: WireBytes, val nestedResults: List<NestedResult> = emptyList()) : ReadOutcome {
        constructor(fileEncoding: ByteArray, nestedResults: List<NestedResult> = emptyList()) : this(WireBytes.of(fileEncoding), nestedResults)
        val fileEncoding: ByteArray get() = fileView.toByteArray()
    }
}

/**
 * The inputs of a read other than the bytes and the capacity. `readers` is 1 for a first reader and 2
 * for a first-and-second reader; `registryVersion` is the reader declaration under P2 section 3.
 * Values 1 and 2 describe historical comparisons. Each segment retains its own header version. An initial `signalled` or a live
 * `cancelled` signal stops the read at the next observation point; `marks` is the input `marks` (P7 2): null honours no mark, otherwise the `limits` that an applicable
 * `hostile` mark applies (P7 2.1). `readFailure` is the failed read of the input (P1 6.4), or null when no read failed:
 * the bytes at its `offset` for its `length` could not be read, and the bytes of the input from `offset` on are not
 * read, whatever bytes the caller passes.
 */
data class ReadInputs(
    val readers: Int = 2,
    val registryVersion: Int = DEFAULT_READER_REGISTRY.toInt(),
    val trustedKeys: List<ByteArray> = emptyList(),
    val heldKeys: List<HeldKey> = emptyList(),
    val holdsReferenceEncoder: Boolean = false,
    val sealingInput: SealingInput? = null,
    val signalled: Boolean = false,
    val readFailure: ReadFailure? = null,
    val marks: MarkLimits? = null,
    val profiles: List<Pair<ULong, ULong>> = emptyList(),
    val cancelled: (() -> Boolean)? = null,
) {
    init {
        require(registryVersion in 1..3) { "registry_version $registryVersion is not implemented" }
        require(profiles.zipWithNext().all { (a, b) -> a.first < b.first }) { "profiles must ascend by code without repeats" }
        require(profiles.all { (p, count) -> count in 1uL..(profileCheckCounts[p] ?: 0uL) }) { "unimplemented profile or check count" }
    }
}

/** What a read ended with before encoding: the encoded `read_stopped`, or the typed `file_result`. */
sealed interface TypedRead {
    /** The deterministic encoding of the `read_stopped` that ended the read. */
    class Stopped @JvmOverloads constructor(val encoding: ByteArray, val child: NestedStop? = null) : TypedRead

    /** The typed `file_result` of a completed read. */
    class Completed(val file: FileResult, val keys: AdmittedKeys, val nestedResults: List<NestedResult> = emptyList()) : TypedRead

    /** The `file_result` variant `first_generation` (P9-3): the first-generation reader's result for the whole input, unchanged. */
    class FirstGeneration(val resultView: WireBytes, val keys: AdmittedKeys) : TypedRead {
        constructor(result: ByteArray, keys: AdmittedKeys) : this(WireBytes.of(result), keys)
        val result: ByteArray get() = resultView.toByteArray()
    }
}

/**
 * Reads `raw` with `capacity` and returns its typed `file_result`, or the encoded `read_stopped` of a budget
 * refusal or cancellation. A first-generation file read by a `first_and_second` reader is the
 * [TypedRead.FirstGeneration] result of the first-generation reader (P9-3).
 */
fun readTyped(raw: ByteArray, capacity: ContentCapacity, inputs: ReadInputs): TypedRead = readTyped(WireBytes.of(raw), capacity, inputs)

fun readTyped(raw: WireBytes, capacity: ContentCapacity, inputs: ReadInputs): TypedRead =
    runRead(raw, capacity, inputs) { it }

internal fun ReadInputs.declaration(): ReadDeclaration =
    ReadDeclaration(readers, registryVersion, profiles, marks, trustedKeys, heldKeys)

internal fun ReadInputs.cancelRequested(): Boolean = signalled || cancelled?.invoke() == true

internal fun ReadInputs.observeCancellation() {
    if (cancelRequested()) throw ReadCancelled()
}

internal fun <T> runRead(raw: WireBytes, capacity: ContentCapacity, inputs: ReadInputs, result: (TypedRead) -> T): T =
    try {
        val setup = admitKeys(capacity, inputs)
        val root = readOneFile(capacity, inputs, setup) {
            raw.slice(0, minOf(raw.size, inputs.readFailure?.offset ?: raw.size))
        }
        inputs.observeCancellation()
        val read = readBundle(root, capacity, inputs, setup)
        if (read is TypedRead.Stopped) {
            result(read)
        } else {
            inputs.observeCancellation()
            result(read).also { inputs.observeCancellation() }
        }
    } catch (stop: BudgetExhausted) {
        result(TypedRead.Stopped(stop.refusal.encode()))
    } catch (stop: ReadCancelled) {
        result(TypedRead.Stopped(stop.encode()))
    }

internal fun admitKeys(capacity: ContentCapacity, inputs: ReadInputs): ReadSetup {
    val budget = WorkBudget(capacity.labellingUnits, capacity.cryptographicUnits, inputs::cancelRequested)
    budget.boundary(KEY_INPUT_VALIDATION)
    require(!inputs.holdsReferenceEncoder || referenceEncoderAvailable()) {
        "holdsReferenceEncoder requires the reference encoder of P7 4.4: libzstd 1.5.7 on x86-64"
    }
    val capture = !capacity.forward && inputs.profiles.any { it.first == 4uL }
    val admission = if (capture) ArrayList<ULong>() else null
    budget.admissionDebits = admission
    val verifier = SignatureVerifier(inputs.heldKeys, inputs.trustedKeys, budget)
    require(inputs.registryVersion >= 2 || inputs.sealingInput == null) { "registry version 1 has no sealing input" }
    val sealing = if (inputs.registryVersion >= 2) validateSealingInput(inputs.sealingInput ?: SealingInput(), budget) else ValidatedSealing()
    budget.admissionDebits = null
    return ReadSetup(budget, verifier, sealing, admission.orEmpty())
}

internal fun readOneFile(
    capacity: ContentCapacity,
    inputs: ReadInputs,
    setup: ReadSetup = admitKeys(capacity, inputs),
    open: () -> WireBytes,
): BundleNode {
    val budget = setup.budget
    budget.boundary()
    val data = open()
    val read = readContent(data, capacity, inputs, setup)
    budget.boundary()
    return if (read.wire.opening.decision == Dispatch.FIRST_GENERATION) {
        BundleNode(TypedRead.FirstGeneration(firstGenerationResult(data), read.admittedKeys), read.usage)
    } else {
        val file = fileResult(read, data, capacity, inputs.profiles, inputs::observeCancellation)
        budget.boundary()
        bundleNode(read, file, capacity, inputs)
    }
}

/**
 * Reads `raw` with `capacity` and returns its encoded `file_result`, or the encoded `read_stopped`
 * of a budget refusal or cancellation. A first-generation file is `[1, result]` (P9-3).
 */
fun readFile(raw: ByteArray, capacity: ContentCapacity, inputs: ReadInputs): ReadOutcome = readFile(WireBytes.of(raw), capacity, inputs)

fun readFile(raw: WireBytes, capacity: ContentCapacity, inputs: ReadInputs): ReadOutcome =
    runRead(raw, capacity, inputs) { read ->
        when (read) {
            is TypedRead.Stopped -> ReadOutcome.Stopped(read.encoding, read.child)
            is TypedRead.Completed -> ReadOutcome.Read(CborOut.encodeView(encodeFile(read.file)), read.nestedResults)
            is TypedRead.FirstGeneration -> ReadOutcome.Read(CborOut.encodeView(firstGenerationFile(read.resultView)))
        }
    }
