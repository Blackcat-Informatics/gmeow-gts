// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.state

import ca.blackcatinformatics.gts.ByteString

/* Recovery and freezing of a working file over storage with stable identity and durable barriers. */

/**
 * A stable locked identity. Reads and writes are exact or throw [StateIoFailure]. `flush` is the durability
 * barrier and throws [StateIoFailure] when the barrier fails.
 */
interface LockedFile {
    fun snapshot(expectedSize: Int): ByteArray

    fun permitted(offset: Int, size: Int): Boolean

    fun write(offset: Int, data: ByteArray)

    fun flush()
}

/**
 * Holds a shared or exclusive lock throughout `use`. An implementation refuses unsupported storage before it calls
 * `use`, and requires durable barriers, stable identity, isolated slot writes and an independently enforced
 * P11 write fence.
 */
interface Storage {
    fun <T> locked(exclusive: Boolean, use: (LockedFile) -> T): T
}

internal fun snapshotOf(file: LockedFile, layout: Layout, meter: Meter): ByteArray {
    meter.debit(Resource.READ to layout.size.toLong())
    val data = file.snapshot(layout.size)
    admit(data.size == layout.size)
    return data
}

/** Selects under a shared lock. For `freeze`, first verifies a durable snapshot. */
fun recover(storage: Storage, layout: Layout, meter: Meter, freeze: Boolean = false): State =
    storage.locked(false) { file ->
        if (freeze) {
            try {
                file.flush()
            } catch (failure: StateIoFailure) {
                throw Indeterminate("freeze barrier", failure)
            }
        }
        layout.recover(snapshotOf(file, layout, meter), meter)
    }

/** Encodes the P12-14 manifest of an observation without graph or projection. */
@Suppress("LongParameterList")
fun frozenManifest(
    release: ByteString,
    definition: Pin,
    instance: ByteString,
    epoch: ULong,
    schema: Pin,
    layout: Pin,
    generation: ULong,
    image: Pin,
): ByteArray =
    encodeValue(
        listOf(
            "gts2 frozen state",
            1,
            release,
            definition.value(),
            instance,
            epoch,
            schema.value(),
            layout.value(),
            generation,
            image.value(),
            listOf(1),
            listOf(1),
        ),
    )

/** The image and the manifest of one observation, in publication order. */
class FrozenBlobs(val image: ByteArray, val manifest: ByteArray)

/**
 * Returns the immutable P4 payloads in publication order for a direct observation. The caller checks disclosure
 * authority and persists both blobs together. This operation makes no currency, graph or projection claim.
 */
fun freezeBlobs(storage: Storage, layout: Layout, meter: Meter): FrozenBlobs {
    val state = recover(storage, layout, meter, freeze = true)
    val image = Pin(ByteString(digest(state.image, meter)), state.image.size.toULong())
    val manifest =
        frozenManifest(layout.release, layout.definition, layout.instance, layout.epoch, layout.schema, layout.placement, state.generation, image)
    return FrozenBlobs(state.image, manifest)
}
