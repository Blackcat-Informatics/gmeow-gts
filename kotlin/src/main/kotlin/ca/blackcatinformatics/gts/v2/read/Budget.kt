// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

/**
 * The complete work budget of a generation 2 read: two credits, typed stops (P7 section 2.2).
 *
 * A read holds one remaining value for each of two credits. Every metered operation is debited
 * before it starts. A debit that its credit cannot cover stops the read with [BudgetExhausted];
 * a caller signal observed at an observation point stops it with [ReadCancelled]. Neither is a
 * result of the read and neither can be mistaken for a success or a partial success.
 */

const val LABELLING = 0
const val CRYPTOGRAPHIC = 1

fun resourceName(resource: Int): String = if (resource == LABELLING) "labelling" else "cryptographic"

const val SEALED_KEY_RESOLUTION = 1
const val SEALED_OPENING = 2
const val OWN_FOLD_LABELLING = 3
const val FOLD_LABELLING = 4
const val SIGNATURE_VERIFICATION = 5
const val CANONICAL_CHECK = 6
const val CONVERTER_LABELLING = 7
const val CONVERTER_COMPACTION = 8
const val KEY_INPUT_VALIDATION = 9

const val ED25519 = 1
const val MLDSA65_ED25519 = 2
val SIGNATURE_CHARGES: Map<Int, Long> = mapOf(ED25519 to 16L, MLDSA65_ED25519 to 64L)
val KEY_IDENTIFIER_CHARGES: Map<Int, Long> = mapOf(ED25519 to 8L, MLDSA65_ED25519 to 64L)

/** `(base, per_block)` of a primitive: the charge is `base + per_block * ceil(n / 8)`. */
data class PrimitiveCharge(val base: Long, val perBlock: Long)

val UNWRAP_CHARGE = PrimitiveCharge(32, 1)
val OPENING_CHARGE = PrimitiveCharge(8, 1)
val RECIPIENT_KEY_CHARGE = PrimitiveCharge(64, 1)

/** Returns `ceil(length / 8)`. */
fun blocks(length: Long): Long = (length + 7) / 8

fun primitiveCharge(constant: PrimitiveCharge, length: Long): Long = constant.base + constant.perBlock * blocks(length)

/** Returns `R(k)`: `ceil(log2 k)` for `k >= 2` and `0` below. */
fun rounds(items: Long): Long = if (items >= 2) (64 - java.lang.Long.numberOfLeadingZeros(items - 1)).toLong() else 0L

/** Charges one merge sort of items of the given logical sizes (L1 section 8.6). */
fun sortCharge(sizes: Iterable<Long>): Long {
    var count = 0L
    var total = 0L
    for (size in sizes) {
        count += 1
        total += 1 + blocks(size)
    }
    return rounds(count) * total
}

/** The refusal `budget` of P7: the resource of the credit and the stage tag. */
data class BudgetRefusal(val resource: Int, val stage: Int) {
    /** The deterministic encoding of the `read_stopped` variant `1`. */
    fun encode(): ByteArray = CborOut.encode(listOf(1, resource, stage))
}

val CANCELLED_ENCODING: ByteArray = CborOut.encode(listOf(2))

/** A debit that its credit cannot cover stopped the read. */
class BudgetExhausted(val refusal: BudgetRefusal) :
    RuntimeException("work budget exhausted: ${resourceName(refusal.resource)} credit at stage ${refusal.stage}")

/** The caller's signal was observed at an observation point. */
class ReadCancelled : RuntimeException("read cancelled") {
    fun encode(): ByteArray = CANCELLED_ENCODING
}

data class Debit(val resource: Int, val stage: Int, val item: String, val units: Long)

/** Debits one metered operation; implemented by the [WorkBudget] meters and by [Recorder]. */
fun interface Meter {
    fun debit(item: String, units: Long)
}

/**
 * The two credits of one read and the debits made against them. `cancelled` is the caller's signal:
 * it is observed immediately before every debit and at every stage boundary. `relabel` maps the stage
 * tag of a labelling run to the tag that the debit carries (the converter of P9 debits its runs at
 * tags 7 and 8). `record` keeps every debit in `ledger`.
 */
class WorkBudget(
    labellingUnits: ULong,
    cryptographicUnits: ULong,
    private val cancelled: (() -> Boolean)? = null,
    private val relabel: Map<Int, Int> = emptyMap(),
    record: Boolean = false,
) {
    val credits: List<ULong> = listOf(labellingUnits, cryptographicUnits)
    val remaining: ULongArray = ulongArrayOf(labellingUnits, cryptographicUnits)
    val ledger: MutableList<Debit>? = if (record) ArrayList() else null

    fun spent(resource: Int): ULong = credits[resource] - remaining[resource]

    /** Observes the caller's signal at a stage boundary. */
    fun boundary() {
        if (cancelled?.invoke() == true) throw ReadCancelled()
    }

    /** Debits `units` of one credit before the operation that they measure. */
    fun debit(resource: Int, stage: Int, item: String, units: Long) {
        boundary()
        val tag = if (resource == LABELLING) relabel[stage] ?: stage else stage
        if (units.toULong() > remaining[resource]) throw BudgetExhausted(BudgetRefusal(resource, tag))
        remaining[resource] -= units.toULong()
        if (ledger != null && units != 0L) ledger.add(Debit(resource, tag, item, units))
    }

    /** Returns the meter of one L1 run whose debits carry `stage`. */
    fun labelling(stage: Int): LabellingMeter = LabellingMeter(this, stage)
}

/** The debits of one L1 run, kept so that a cached run can be debited again. */
class LabellingMeter(private val budget: WorkBudget, private val stage: Int) : Meter {
    val entries: MutableList<Pair<String, Long>> = ArrayList()

    override fun debit(item: String, units: Long) {
        budget.debit(LABELLING, stage, item, units)
        if (units != 0L) entries.add(item to units)
    }

    /** Debits the entries of an earlier run of the same input, in order. */
    fun replay(replayed: Iterable<Pair<String, Long>>) {
        for ((item, units) in replayed) debit(item, units)
    }
}

/** A meter that keeps its debits without any credit, to replay them later. */
class Recorder : Meter {
    val entries: MutableList<Pair<String, Long>> = ArrayList()

    override fun debit(item: String, units: Long) {
        if (units != 0L) entries.add(item to units)
    }
}

/** Returns the refusal that the debit order gives for `credits`: the first debit whose running sum exceeds its credit. */
fun firstRefusal(ledger: Iterable<Debit>, credits: List<ULong>): BudgetRefusal? {
    val sums = ulongArrayOf(0uL, 0uL)
    for (debit in ledger) {
        sums[debit.resource] += debit.units.toULong()
        if (sums[debit.resource] > credits[debit.resource]) return BudgetRefusal(debit.resource, debit.stage)
    }
    return null
}

/** The typed result `cancelled` of P7: the read stopped on the caller's signal. */
data object Cancelled {
    fun encode(): ByteArray = CANCELLED_ENCODING
}
