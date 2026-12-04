// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import org.bouncycastle.crypto.digests.Blake3Digest
import org.bouncycastle.crypto.params.Blake3Parameters

/** Validate and rebuild GTS v2 recipes and values (P4 sections 3 and 6). */

private const val UNIT_CONTEXT = "gts2 unit"

enum class RebuildKind {
    RECIPE,
    VALUE,
    ;

    val text: String get() = name.lowercase()
}

enum class RebuildFailure {
    CHUNK,
    BLOB_LENGTH,
    BLOB_DIGEST,
    ;

    val text: String get() = name.lowercase()
}

/** Returns `length` bytes of BLAKE3 in key derivation mode under `context`, as `blake3(data, derive_key_context=context)` does. */
fun contextDigest(context: String, data: ByteArray, length: Int = 32): ByteArray {
    val digest = Blake3Digest(256)
    digest.init(Blake3Parameters.context(context.toByteArray(Charsets.UTF_8)))
    digest.update(data, 0, data.size)
    val out = ByteArray(length)
    digest.doFinal(out, 0, length)
    return out
}

/** The first content violation in a recipe or value declaration. */
class EntryListError(reason: WireReason, offset: Int) : WireError(reason, offset)

/** One entry of a recipe or value: the unit digest and its length. */
class Entry(val digest: ByteArray, val length: ULong) {
    override fun equals(other: Any?): Boolean = other is Entry && length == other.length && digest.contentEquals(other.digest)

    override fun hashCode(): Int = 31 * digest.contentHashCode() + length.hashCode()

    override fun toString(): String = "Entry(${digest.joinToString("") { "%02x".format(it) }}, $length)"
}

/**
 * Validates the decoded entry list against its enclosing declaration. Throws [EntryListError]
 * for the first violation.
 */
fun decodeEntries(payload: ByteArray, kind: RebuildKind, entryCount: ULong, totalLength: ULong): List<Entry> {
    if (entryCount < (if (kind == RebuildKind.RECIPE) 2uL else 1uL)) throw EntryListError(WireReason.OUT_OF_RANGE, 0)
    val cursor = Decoder(payload, 0) { reason, offset -> EntryListError(reason, offset) }
    val length = cursor.array()
    val entries = ArrayList<Entry>()
    var done = 0uL
    while (done < length) {
        cursor.record(2)
        entries.add(Entry(cursor.bytes(32), cursor.uint()))
        done += 1uL
    }
    if (cursor.offset != payload.size) throw EntryListError(WireReason.WRONG_LENGTH, cursor.offset)
    if (length != entryCount) throw EntryListError(WireReason.INCONSISTENT_COUNTS, 0)
    if (entries.any { it.length == 0uL }) throw EntryListError(WireReason.OUT_OF_RANGE, 0)
    val actual = sumOrNull(entries.map { it.length }) ?: throw EntryListError(WireReason.OUT_OF_RANGE, 0)
    if (actual != totalLength) throw EntryListError(WireReason.INCONSISTENT_COUNTS, 0)
    return entries
}

/** Returns the BLAKE3 name of the given unit, blob or value octets. */
fun unitDigest(data: ByteArray): ByteArray = contextDigest(UNIT_CONTEXT, data)

private class VerifiedUnit(val position: Int, val data: ByteArray)

private fun digestKey(digest: ByteArray): String = String(digest, Charsets.ISO_8859_1)

/** The first verified unit per digest in one segment. The index keeps the arrays it is given; callers must not change them. */
class UnitIndex {
    private val units = HashMap<String, VerifiedUnit>()

    /**
     * Checks one copy and indexes it if verified. Add units in file order, only units whose
     * enclosing payload passed its own checks, and index all units of a pack before processing any
     * declaration in that pack. A false result means the copy has the P4 payload_digest finding.
     */
    fun add(position: Int, digest: ByteArray, data: ByteArray): Boolean {
        if (!unitDigest(data).contentEquals(digest)) return false
        units.getOrPut(digestKey(digest)) { VerifiedUnit(position, data) }
        return true
    }

    /** Finds the first verified copy when it is in range for a declaration. */
    fun atOrBefore(position: Int, digest: ByteArray): ByteArray? {
        val unit = units[digestKey(digest)]
        if (unit == null || unit.position > position) return null
        return unit.data
    }

    /** Returns the first verified copy's position, if there is one. */
    fun firstPosition(digest: ByteArray): Int? = units[digestKey(digest)]?.position
}

/** The result of rebuilding a declaration. */
sealed interface RebuildResult

/** Verified octets held as references to their stored units. */
class VerifiedRebuild(val parts: List<ByteArray>) : RebuildResult {
    /** Materializes the concatenation for a caller that needs one byte string. */
    fun toBytes(): ByteArray {
        val out = ByteArray(parts.sumOf { it.size })
        var at = 0
        for (part in parts) {
            part.copyInto(out, at)
            at += part.size
        }
        return out
    }
}

/** A failed rebuild; `laterUnitMissing` is not part of equality. */
class IncompleteRebuild(val reason: RebuildFailure, val laterUnitMissing: Boolean? = null) : RebuildResult {
    /** Whether every unit was present; throws [IllegalStateException] for a recipe length failure without unit availability. */
    val allUnitsPresent: Boolean
        get() {
            check(!(reason == RebuildFailure.BLOB_LENGTH && laterUnitMissing == null)) {
                "recipe length failure lacks unit availability"
            }
            return reason != RebuildFailure.CHUNK && laterUnitMissing != true
        }

    override fun equals(other: Any?): Boolean = other is IncompleteRebuild && reason == other.reason

    override fun hashCode(): Int = reason.hashCode()

    override fun toString(): String = "IncompleteRebuild($reason)"
}

/** The declaration was refused for capacity; `count` is the attempted total after the uint bound. */
data class RefusedRebuild(val count: ULong) : RebuildResult

/** The access mode does not run rebuilds. */
data object UncheckedRebuild : RebuildResult

/** A folded declaration with validated entries, at its file `position`. */
class RebuildDeclaration(
    val position: Int,
    val digest: ByteArray,
    val totalLength: ULong,
    val entries: List<Entry>,
    val kind: RebuildKind? = null,
)

/** Charges folded declarations in file order across a read. */
class RebuildBudget(private val limit: ULong, private val enabled: Boolean = true) {
    var total = 0uL
        private set
    private var refusing = false

    /** The totals of the limits of an honoured `hostile` mark over the declarations of the scope being read (P7 2.1), or null. */
    var scope: RebuildBudget? = null

    private fun chargeTotal(length: ULong): RefusedRebuild? {
        val charge = total + length
        val overflow = charge < total
        if (refusing || overflow || charge > limit) {
            refusing = true
            return RefusedRebuild(if (overflow) UINT_MAX else charge)
        }
        total = charge
        return null
    }

    /** Charges a folded declaration with validated entries to the total of the read and to that of `scope`, then rebuilds it. */
    fun rebuild(index: UnitIndex, declaration: RebuildDeclaration): RebuildResult {
        if (!enabled) return UncheckedRebuild
        chargeTotal(declaration.totalLength)?.let { return it }
        scope?.chargeTotal(declaration.totalLength)?.let { return it }

        val hasher = Blake3Digest(256)
        hasher.init(Blake3Parameters.context(UNIT_CONTEXT.toByteArray(Charsets.UTF_8)))
        val parts = ArrayList<ByteArray>()
        for ((ordinal, entry) in declaration.entries.withIndex()) {
            val unit = index.atOrBefore(declaration.position, entry.digest) ?: return IncompleteRebuild(RebuildFailure.CHUNK)
            if (unit.size.toULong() != entry.length) {
                // Keep the first P4 failure. P7 compaction also needs to distinguish whether this
                // declaration has every unit.
                val missing =
                    if (declaration.kind == RebuildKind.RECIPE) {
                        declaration.entries.drop(ordinal + 1).any { index.atOrBefore(declaration.position, it.digest) == null }
                    } else {
                        null
                    }
                return IncompleteRebuild(RebuildFailure.BLOB_LENGTH, missing)
            }
            parts.add(unit)
            hasher.update(unit, 0, unit.size)
        }
        val digest = ByteArray(32)
        hasher.doFinal(digest, 0)
        if (!digest.contentEquals(declaration.digest)) return IncompleteRebuild(RebuildFailure.BLOB_DIGEST)
        return VerifiedRebuild(parts)
    }
}
