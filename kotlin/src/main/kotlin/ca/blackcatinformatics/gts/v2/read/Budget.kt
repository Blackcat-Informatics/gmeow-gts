// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import java.math.BigInteger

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

val KEY_IDENTIFIER_CHARGES: Map<Int, Long> = mapOf(2 to 64L)

/** `(base, per_block)` of a primitive: the charge is `base + per_block * ceil(n / 8)`. */
data class PrimitiveCharge(val base: Long, val perBlock: Long)

val UNWRAP_CHARGE = PrimitiveCharge(32, 1)
val OPENING_CHARGE = PrimitiveCharge(8, 1)
val RECIPIENT_KEY_CHARGE = PrimitiveCharge(64, 1)

/** Returns `ceil(length / 8)`. */
fun blocks(length: Long): Long = length / 8 + if (length % 8 == 0L) 0 else 1

/** The logical size of one item in a sort or sequence, for any admitted L1 line length. */
fun itemUnits(length: BigInteger): BigInteger = BigInteger.ONE + (length + BigInteger.valueOf(7)).shiftRight(3)

fun primitiveCharge(constant: PrimitiveCharge, length: Long): Long = constant.base + constant.perBlock * blocks(length)

/** Returns `R(k)`: `ceil(log2 k)` for `k >= 2` and `0` below. */
fun rounds(items: Long): Long = if (items >= 2) (64 - java.lang.Long.numberOfLeadingZeros(items - 1)).toLong() else 0L

/** Charges one merge sort of items of the given logical sizes (L1 section 8.6). */
fun sortCharge(sizes: Iterable<BigInteger>): BigInteger {
    var count = 0L
    var total = BigInteger.ZERO
    for (size in sizes) {
        count += 1
        total += itemUnits(size)
    }
    return BigInteger.valueOf(rounds(count)) * total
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
class ReadCancelled(val stage: Int? = null) : RuntimeException("read cancelled") {
    fun encode(): ByteArray = CANCELLED_ENCODING
}

data class Debit(val resource: Int, val stage: Int, val item: String, val units: ULong)

/** Debits one metered operation; implemented by the [WorkBudget] meters and by [Recorder]. */
fun interface Meter {
    fun debit(item: String, units: BigInteger)

    fun debit(item: String, units: Long) = debit(item, BigInteger.valueOf(units))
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
    private val remaining = arrayOf(labellingUnits, cryptographicUnits)
    val ledger: MutableList<Debit>? = if (record) ArrayList() else null
    /** Captures only the paid key schedule, including zero-cost ordering observations. */
    internal var admissionDebits: MutableList<ULong>? = null

    fun spent(resource: Int): ULong = credits[resource] - remaining[resource]

    /** Observes the caller's signal at a stage boundary. */
    fun boundary() = boundary(null)

    internal fun boundary(stage: Int?) {
        if (cancelled?.invoke() == true) throw ReadCancelled(stage)
    }

    /** Debits `units` of one credit before the operation that they measure. */
    fun debit(resource: Int, stage: Int, item: String, units: Long) {
        require(units >= 0) { "a work debit must be nonnegative" }
        debitUnsigned(resource, stage, item, units.toULong())
    }

    internal fun debitExact(resource: Int, stage: Int, item: String, units: BigInteger) {
        require(units.signum() >= 0) { "a work debit must be nonnegative" }
        debitUnsigned(resource, stage, item, units.toLong().toULong(), overflow = units.bitLength() > ULong.SIZE_BITS)
    }

    internal fun debitUnsigned(resource: Int, stage: Int, item: String, units: ULong, overflow: Boolean = false) {
        val tag = if (resource == LABELLING) relabel[stage] ?: stage else stage
        boundary(tag)
        if (overflow || units > remaining[resource]) throw BudgetExhausted(BudgetRefusal(resource, tag))
        remaining[resource] -= units
        admissionDebits?.add(units)
        if (ledger != null && units != 0uL) ledger.add(Debit(resource, tag, item, units))
    }

    /** Returns the meter of one L1 run whose debits carry `stage`. */
    fun labelling(stage: Int): LabellingMeter = LabellingMeter(this, stage)
}

/** The debits of one L1 run, kept so that a cached run can be debited again. */
class LabellingMeter(private val budget: WorkBudget, private val stage: Int) : Meter {
    val entries: MutableList<Pair<String, BigInteger>> = ArrayList()

    override fun debit(item: String, units: BigInteger) {
        budget.debitExact(LABELLING, stage, item, units)
        entries.add(item to units)
    }

    /** Debits the entries of an earlier run of the same input, in order. */
    fun replay(replayed: Iterable<Pair<String, BigInteger>>) {
        for ((item, units) in replayed) debit(item, units)
    }
}

/** A meter that keeps its debits without any credit, to replay them later. */
class Recorder : Meter {
    val entries: MutableList<Pair<String, BigInteger>> = ArrayList()

    override fun debit(item: String, units: BigInteger) {
        entries.add(item to units)
    }
}
