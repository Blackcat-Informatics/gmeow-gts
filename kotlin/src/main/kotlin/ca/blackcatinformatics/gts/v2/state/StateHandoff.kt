// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.state

import ca.blackcatinformatics.gts.ByteString
import ca.blackcatinformatics.gts.WireBytes
import ca.blackcatinformatics.gts.v2.read.Authenticity
import ca.blackcatinformatics.gts.v2.read.BlobDeclaration
import ca.blackcatinformatics.gts.v2.read.BlobReference
import ca.blackcatinformatics.gts.v2.read.BudgetExhausted
import ca.blackcatinformatics.gts.v2.read.ContentCapacity
import ca.blackcatinformatics.gts.v2.read.ContentRead
import ca.blackcatinformatics.gts.v2.read.Iri
import ca.blackcatinformatics.gts.v2.read.ReadInputs
import ca.blackcatinformatics.gts.v2.read.SealingInput
import ca.blackcatinformatics.gts.v2.read.SignatureStatus
import ca.blackcatinformatics.gts.v2.read.TermRef
import ca.blackcatinformatics.gts.v2.read.admitKeys
import ca.blackcatinformatics.gts.v2.read.decodeFrame
import ca.blackcatinformatics.gts.v2.read.readContent
import ca.blackcatinformatics.gts.v2.read.unitDigest
import java.math.BigInteger
import java.security.MessageDigest

/*
 * P12 section 10: verify a checkpoint and handoff between two working files.
 *
 * The verifier takes every release identifier, extent, pin, key, grant, head, asset name and field mapping from its
 * caller. Nothing in either file supplies that authority. The operation writes no working byte and invokes no guest.
 */

private const val REGISTRY = 3
private const val DEFINITION_FIELDS = 10
private const val DECISION_FIXED = 136
private const val GENERATION_BYTES = 8
private const val BLOCKED_ORDER_OPAQUE = "opaque"
private const val BLOCKED_ORDER_UNAVAILABLE = "unavailable"
private const val BLOCKED_ORDER_INCOMPLETE = "incomplete"
private val BLOCKED_ORDER = listOf(BLOCKED_ORDER_OPAQUE, BLOCKED_ORDER_UNAVAILABLE, BLOCKED_ORDER_INCOMPLETE)

private fun assetOf(admission: FileAdmission, name: String): Pin = admission.assets[name] ?: throw InvalidState("asset $name")

private fun snapshot(storage: Storage, size: Int): ByteArray =
    storage.locked(false) { file -> file.snapshot(size) }.also { admit(it.size == size) }

private fun generationOf(bytes: ByteArray): ULong {
    var value = 0uL
    for (index in GENERATION_BYTES - 1 downTo 0) value = (value shl 8) or (bytes[index].toULong() and 0xffuL)
    return value
}

private fun foldRelease(prefix: ByteArray, admission: FileAdmission, trust: Trust, capacity: ContentCapacity): ContentRead {
    val inputs =
        ReadInputs(
            registryVersion = REGISTRY,
            trustedKeys = trust.trusted.map { it.bytes },
            heldKeys = listOf(trust.key),
            sealingInput = SealingInput(segmentKeys = listOf(admission.segmentKey)),
        )
    return try {
        readContent(WireBytes.of(prefix), capacity, inputs, admitKeys(capacity, inputs))
    } catch (stop: BudgetExhausted) {
        throw CapacityExceeded("release capacity", 0, stop)
    }
}

/** Reads the immutable prefix and resolves every required asset by its IRI. */
@Suppress("LongParameterList")
internal fun admitRelease(raw: ByteArray, admission: FileAdmission, trust: Trust, view: View, capacity: ContentCapacity, work: Work): AdmittedRelease {
    admit(raw.size >= admission.immutableLength)
    val prefix = raw.copyOfRange(0, admission.immutableLength)
    work.debit(WorkItem.INPUT_BYTES, prefix.size.toLong())
    val read = foldRelease(prefix, admission, trust, capacity)
    val fold = read.fold ?: throw InvalidState("invalid release")
    admit(read.wire.segments.size == 1)
    val segment = read.wire.segments[0]
    admit(segment.endOffset == prefix.size.toLong() && segment.framingFailure == null)
    admit(read.findings.isEmpty())
    val visibility = read.visibility
    if (visibility == null || !visibility.complete) throw InvalidState("incomplete sealed view")
    val position = read.lastCommits[0] ?: throw InvalidState("missing commit")
    val commit = segment.frames.firstOrNull { it.position == position }
    if (commit == null || commit.link.effectiveIdentifier != admission.release) throw InvalidState("release mismatch")
    admit(read.authentication.size == 1)
    val auth = read.authentication[0]
    admit(auth.authenticity == Authenticity.AUTHENTICATED && position in auth.authenticatedPositions)
    admit(
        auth.signatures.any { (at, results) ->
            at == position && results.any { it.outcome.status == SignatureStatus.VALID && it.keyId in trust.trusted && it.authenticated }
        },
    )
    val dataset = fold.visibleDataset
    val names = HashMap<String, MutableSet<ByteString>>()
    for (binding in dataset.bindings) {
        work.debit(WorkItem.REFERENCES, 1)
        val leaf = binding.term as? TermRef ?: continue
        val term = fold.terms.term(leaf.id)
        val referent = binding.referent
        if (term is Iri && referent is BlobReference && referent.algorithm == 1uL) {
            names.getOrPut(term.text) { HashSet() }.add(referent.digest)
        }
    }
    val members = HashMap<ByteString, BlobDeclaration>()
    for (declaration in dataset.blobDeclarations) {
        if (declaration.name.algorithm == 1uL && declaration.location.segment == 0 && declaration.location.position < position) {
            members[declaration.name.digest] = declaration
        }
    }
    val assets = LinkedHashMap<Pin, ByteArray>()
    val blocked = ArrayList<String>()
    for ((suffix, pin) in admission.assets) {
        work.debit(WorkItem.REFERENCES, 1)
        val bound = names[admission.namespace + suffix].orEmpty()
        val body = members[pin.digest]?.source()?.toByteArray()
        when {
            pin.digest in view.hidden -> blocked.add(BLOCKED_ORDER_OPAQUE)
            pin.digest in view.denied -> blocked.add(BLOCKED_ORDER_UNAVAILABLE)
            pin.digest in view.omitted || bound.isEmpty() -> blocked.add(BLOCKED_ORDER_INCOMPLETE)
            bound != setOf(pin.digest) || pin.digest !in members -> throw InvalidState("asset $suffix")
            body == null -> blocked.add(BLOCKED_ORDER_INCOMPLETE)
            else -> {
                work.debit(WorkItem.DECODED_BYTES, body.size.toLong())
                work.meter.debit(Resource.HASHED to body.size.toLong(), Resource.CRYPTO to 1L)
                admit(body.size.toULong() == pin.size && ByteString(unitDigest(body)) == pin.digest)
                assets[pin] = body
            }
        }
    }
    val verdict = BLOCKED_ORDER.firstOrNull { it in blocked } ?: "verified"
    return AdmittedRelease(read, assets, verdict)
}

@Suppress("LongParameterList")
private fun layoutOf(
    release: AdmittedRelease,
    admission: FileAdmission,
    prefix: ByteArray,
    predecessor: Pair<Pin, Pin>,
    work: Work,
    key: Protection,
): Layout {
    val request = LayoutRequest(work.limits.fields, key, 2, predecessor, release.assets, work.fieldsDebit())
    return layoutFromRead(release.read, prefix, admission.release, assetOf(admission, "definition"), request)
}

/** Compares each slot's extent, identifier and generation, outside the meter. */
private fun inventory(raw: ByteArray, layout: Layout, admitted: FileAdmission, limits: HandoffLimits): Boolean {
    val slots = layout.banks.flatten()
    val listing = admitted.slots
    if (slots.size != listing.size || layout.size != raw.size) return false
    val probe = Meter(Resources(raw.size.toLong(), 0, limits.bytesHashed, limits.cryptographicOperations))
    for ((slot, wanted) in slots.zip(listing)) {
        if (slot.offset != wanted.offset || slot.end - slot.offset != wanted.length) return false
        val opened = slot.open(raw, layout.key, probe) ?: return false
        if (ByteString(opened.identifier) != wanted.identifier || generationOf(opened.clear) != wanted.generation) return false
    }
    return decodeFrame(layout.terminal, 0, REGISTRY.toULong()).identifier == admitted.terminalCommit
}

/** Requires each intact decision to commit to the request the caller derives. */
private fun checkHistory(layout: Layout, state: State, history: History, work: Work) {
    val bodies = history.requests(layout, state)
    admit(bodies.size == state.decisions.size && bodies.size == 2)
    for ((decision, body) in state.decisions.zip(bodies)) {
        admit(decision.request.contentEquals(digest(body, work.meter)))
    }
}

/**
 * Applies the authorized mapping to the old image. Throws [UnsupportedState] for a field that is repeated or carries
 * presence, which the mapping does not convert.
 */
@Suppress("LongParameterList")
internal fun mapImage(old: Layout, image: ByteArray, new: Layout, mapping: List<FieldMap>, assets: Map<String, Pin>, work: Work): ByteArray {
    val output = ByteArray(new.initial.size)
    for (row in mapping) {
        val before = old.fields[row.source] ?: throw InvalidState("mapped field")
        val after = new.fields[row.target] ?: throw InvalidState("mapped field")
        if (before.count != 1L || after.count != 1L || after.presence != null) throw UnsupportedState("mapped field shape")
        var value = before.decode(image, 0) as? ByteArray ?: throw InvalidState("mapped value")
        if (row.publish != null) {
            val pin = assets[row.publish] ?: throw InvalidState("unmapped asset")
            work.meter.debit(Resource.HASHED to value.size.toLong(), Resource.CRYPTO to 1L)
            admit(Pin.of(value) == pin)
            value = pin.digest.bytes
        }
        admit(value.size * 8L == after.width && after.start % 8 == 0L)
        value.copyInto(output, (after.start / 8).toInt())
    }
    return output
}

/** Verifies both banks and both decisions. Selected-page recovery cannot. */
private fun initialization(storage: Storage, layout: Layout, work: Work): List<BigInteger> {
    val meter = work.meter
    val raw =
        storage.locked(false) { file ->
            try {
                file.flush()
            } catch (failure: StateIoFailure) {
                throw Indeterminate("initialization barrier", failure)
            }
            meter.debit(Resource.READ to layout.size.toLong())
            file.snapshot(layout.size)
        }
    layout.verifyStructure(raw)
    val opened =
        layout.banks.map { bank -> bank.map { it.open(raw, layout.key, meter) ?: throw InvalidState("slot integrity") } }
    val pages = layout.parts(layout.initial)
    val ids = ArrayList<ByteArray>()
    for ((which, slots) in opened.withIndex()) {
        for ((index, page) in pages.withIndex()) {
            admit(slots[index].clear.contentEquals(ByteArray(GENERATION_BYTES) + page))
            if (which == 0) ids.add(slots[index].identifier)
        }
    }
    val bits = ByteArray((pages.size + 7) / 8)
    val image = digest(layout.initial, meter)
    val directory = digest(ids.fold(bits) { all, id -> all + id }, meter)
    val selections = ArrayList<BigInteger>()
    for (slots in opened) {
        val body = slots.last().clear
        admit(body.size == DECISION_FIXED + bits.size && body.copyOfRange(0, 8).all { it == 0.toByte() })
        admit(sameAt(body, 8, image) && body.copyOfRange(40, 104).all { it == 0.toByte() })
        admit(sameAt(body, 104, directory) && body.copyOfRange(DECISION_FIXED, body.size).contentEquals(bits))
        selections.add(BigInteger(1, body.copyOfRange(DECISION_FIXED, body.size).reversedArray()))
    }
    return selections
}

/** A writable clone of a frozen image, with the facts that judge it. */
@Suppress("LongParameterList")
class CloneCandidate(
    val definition: ByteArray,
    val sourceInstance: ByteString,
    val predecessor: Pair<Pin, Pin>,
    val sourceKey: Protection,
    val frozen: ByteArray,
    val assets: Map<Pin, ByteArray>,
    val key: Protection,
)

/**
 * Judges a writable clone of a frozen image. A clone is valid when it starts a new instance at epoch zero without a
 * migration, takes the admitted frozen image as its initial data and holds fresh key material. The lineage check of
 * P12-3 against the source's admitted definition and frozen manifest decides whether it continues the source; a clone
 * at epoch zero never does. The image validation charges `work` as the main path does and throws [CapacityExceeded] at
 * the first refused charge. Returns the verdict and whether the clone continues the source.
 */
fun checkClone(clone: CloneCandidate, work: Work): Pair<String, Boolean> {
    val d = fields(record(clone.definition, LimitedList.PAGES), DEFINITION_FIELDS)
    val get = { pin: Pin -> clone.assets[pin] ?: throw InvalidState("unbound state asset") }
    try {
        admit(d[0] == "gts2 state" && number(d[1]) == 1uL)
        admit(number(d[3]) == 0uL && d[9] == listOf(1uL))
        admit(octets(d[2]) != clone.sourceInstance)
        admit(Pin.parse(d[6]) == Pin.of(clone.frozen))
        val keyId = octets(fields(fields(d[8], 2)[1], 2)[1])
        admit(keyId == clone.key.keyId && keyId != clone.sourceKey.keyId)
        admit(!MessageDigest.isEqual(clone.key.secret, clone.sourceKey.secret))
        val objects = clone.assets.keys.map { it.digest }.toSet()
        val pages = d[7] as? List<*> ?: throw InvalidState("invalid state record")
        validateImage(
            clone.frozen,
            pages.map { it as Any },
            get(Pin.parse(d[4])),
            get(Pin.parse(d[5])),
            get,
            objects,
            work.limits.fields,
            work.fieldsDebit(),
        )
    } catch (_: InvalidState) {
        return "invalid" to false
    }
    return try {
        checkLineage(d, clone.predecessor, get)
        "valid" to true
    } catch (_: InvalidContinuation) {
        "valid" to false
    }
}

/**
 * Applies the checks of P12 section 10 in order and stops at the first failure.
 *
 * The verifier owns every check the procedure states: release admission and asset resolution, the slot inventory,
 * P12-7 selection, the durability barrier, repeat verification and freeze against the admitted pins, the head
 * comparison, key rotation, the lineage and mapping checks, both candidate banks and the candidate's freshness. The
 * caller supplies what the procedure leaves to the host through [HandoffTerms]. `history` derives the request body
 * that each source decision commits to, because the request grammar and invocation identifiers belong to the
 * application; pass null to make no application-level history check.
 *
 * The outcome reports every dimension decided before the stop. A refused charge reports `capacity`, the resource and
 * its requested total. An unavailable page key reports `source` or `keyRotation` as `opaque`. A mapping that needs a
 * repeated field or presence bit reports `mapping` as `unsupported`. The operation writes no working byte and invokes
 * no guest.
 */
fun verifyHandoff(source: HandoffFile, candidate: HandoffFile, terms: HandoffTerms): Handoff {
    val result = Handoff()
    val work = Work(terms.limits)
    val ledgers = listOf(CountingLedger(source.admission.pageKey.ledger), CountingLedger(candidate.admission.pageKey.ledger))
    val run =
        HandoffRun(
            source,
            candidate,
            terms,
            result,
            work,
            source.admission.pageKey.withLedger(ledgers[0]),
            candidate.admission.pageKey.withLedger(ledgers[1]),
        )
    try {
        run.verify()
    } catch (refused: CapacityExceeded) {
        val resource = refused.resource ?: throw refused
        result.status = "capacity"
        result.capacity = resource to refused.requested
    }
    result.keyUses = ledgers.sumOf { it.uses }
    result.charges = work.totals()
    result.workingBytesWritten = work.meter.write
    return result
}

/** A source observation that the procedure compares with the admitted pins. */
private class SourceFreeze(val state: State, val blobs: FrozenBlobs, val frozen: Pin)

@Suppress("LongParameterList")
private class HandoffRun(
    private val source: HandoffFile,
    private val candidate: HandoffFile,
    private val terms: HandoffTerms,
    private val result: Handoff,
    private val work: Work,
    private val oldKey: Protection,
    private val newKey: Protection,
) {
    private val old = source.admission
    private val new = candidate.admission
    private val meter = work.meter

    fun verify() {
        // 1. Admit the source and the candidate.
        val oldRaw = snapshot(source.storage, old.length)
        val oldLayout = admitSource(oldRaw) ?: return
        val newRaw = snapshot(candidate.storage, new.length)
        val arrived =
            try {
                admitRelease(newRaw, new, terms.trust, terms.view, terms.capacity, work)
            } catch (_: InvalidState) {
                result.completeness = "invalid"
                return
            }
        result.completeness = arrived.completeness
        result.sourceAssets = admittedAssets
        if (arrived.completeness != "verified") return
        result.sourceAdmitted = inventory(oldRaw, oldLayout, old, work.limits)
        // Any uncertainty about the source withholds export and every effect.
        if (!result.sourceAdmitted) return
        // 2. Freeze the source and compare it with the trusted head.
        val freeze = freezeSource(oldLayout) ?: return
        // 3. Check the mapping in the separately admitted successor.
        val newLayout = admitSuccessor(newRaw, arrived, oldLayout, freeze) ?: return
        // 4. Check the candidate's two banks and both decisions.
        checkBanks(newRaw, newLayout, freeze)
    }

    private var admittedAssets: Map<Pin, ByteArray> = emptyMap()

    private fun admitSource(oldRaw: ByteArray): Layout? =
        try {
            val released = admitRelease(oldRaw, old, terms.trust, View(), terms.capacity, work)
            admit(released.completeness == "verified")
            admittedAssets = released.assets
            val layout = layoutOf(released, old, oldRaw.copyOfRange(0, old.immutableLength), old.predecessor, work, oldKey)
            admit(layout.size == old.length && layout.epoch == old.epoch)
            layout
        } catch (_: OpaqueState) {
            result.source = "opaque"
            null
        } catch (_: InvalidState) {
            result.source = "invalid"
            null
        } catch (_: UnsupportedState) {
            result.source = "invalid"
            null
        }

    private fun freezeSource(layout: Layout): SourceFreeze? {
        val markBytes = meter.openedBytes
        val markOpens = meter.opened
        try {
            val state = recover(source.storage, layout, meter)
            admit(state.generation == old.generation)
            val blobs = freezeBlobs(source.storage, layout, meter)
            result.selectionOpens = (meter.openedBytes - markBytes) to (meter.opened - markOpens)
            admit(blobs.image.contentEquals(state.image))
            terms.history?.let { checkHistory(layout, state, it, work) }
            val frozen = Pin(ByteString(digest(blobs.manifest, meter)), blobs.manifest.size.toULong())
            admit(frozen == old.manifest)
            admit(Pin(ByteString(digest(blobs.image, meter)), blobs.image.size.toULong()) == old.selectedImage)
            result.frozen = blobs
            result.source = Head(layout.instance, layout.epoch, state.generation, frozen).compare(terms.head)
            return if (result.source == "current") SourceFreeze(state, blobs, frozen) else null
        } catch (_: Indeterminate) {
            result.source = "indeterminate"
        } catch (_: InvalidState) {
            result.source = "invalid"
        } catch (_: IncompleteExtent) {
            result.source = "invalid"
        }
        return null
    }

    private fun admitSuccessor(newRaw: ByteArray, arrived: AdmittedRelease, oldLayout: Layout, freeze: SourceFreeze): Layout? {
        val arriving = arrived.assets
        if (MessageDigest.isEqual(oldKey.secret, newKey.secret) || oldKey.keyId == newKey.keyId) {
            result.keyRotation = "invalid"
            return null
        }
        result.keyRotation = "verified"
        val newPrefix = newRaw.copyOfRange(0, new.immutableLength)
        work.debit(WorkItem.PAGES, oldLayout.pages.size.toLong())
        val bound = { pin: Pin -> arriving[pin] ?: throw InvalidState("unbound state asset") }
        // The lineage check decides the continuation before anything else of the successor is judged.
        val predecessor = assetOf(old, "definition") to freeze.frozen
        try {
            checkLineage(fields(record(bound(assetOf(new, "definition")), LimitedList.PAGES), DEFINITION_FIELDS), predecessor, bound)
        } catch (_: InvalidContinuation) {
            result.continuation = "invalid"
            return null
        } catch (_: InvalidState) {
            result.completeness = "invalid"
            return null
        }
        result.continuation = "verified"
        val layout =
            try {
                layoutOf(arrived, new, newPrefix, predecessor, work, newKey)
            } catch (_: OpaqueState) {
                result.keyRotation = "opaque"
                return null
            } catch (_: InvalidMigration) {
                result.mapping = "invalid"
                return null
            } catch (_: InvalidState) {
                result.completeness = "invalid"
                return null
            }
        work.debit(WorkItem.PAGES, layout.pages.size.toLong())
        return if (mappingHolds(oldLayout, layout, arriving, freeze)) layout else null
    }

    private fun mappingHolds(oldLayout: Layout, layout: Layout, arriving: Map<Pin, ByteArray>, freeze: SourceFreeze): Boolean {
        val holds =
            try {
                val mapping = terms.mapping
                admit(mapping != null)
                admit(assetOf(new, "previous") == assetOf(old, "definition"))
                admit(arriving[assetOf(new, "manifest")]?.contentEquals(freeze.blobs.manifest) == true)
                admit(arriving[assetOf(new, "frozen")]?.contentEquals(freeze.blobs.image) == true)
                val mapped = mapImage(oldLayout, freeze.blobs.image, layout, mapping.orEmpty(), new.assets, work)
                layout.checkValues(mapped)
                mapped.contentEquals(layout.initial) && Pin(ByteString(digest(mapped, meter)), mapped.size.toULong()) == new.selectedImage
            } catch (_: UnsupportedState) {
                result.mapping = "unsupported"
                return false
            } catch (_: InvalidState) {
                false
            }
        result.mapping = if (holds) "verified" else "invalid"
        return holds
    }

    private fun checkBanks(newRaw: ByteArray, layout: Layout, freeze: SourceFreeze) {
        result.successorAdmitted = inventory(newRaw, layout, new, work.limits)
        if (!result.successorAdmitted || layout.size != new.length) {
            result.successorAdmitted = false
            result.initialization = "invalid"
            return
        }
        val markBytes = meter.openedBytes
        val markOpens = meter.opened
        val selections =
            try {
                initialization(candidate.storage, layout, work)
            } catch (_: Indeterminate) {
                result.initialization = "indeterminate"
                return
            } catch (_: InvalidState) {
                result.initialization = "invalid"
                return
            } catch (_: IncompleteExtent) {
                result.initialization = "invalid"
                return
            }
        result.candidateOpens = (meter.openedBytes - markBytes) to (meter.opened - markOpens)
        if (selections.any { it.signum() != 0 }) {
            result.initialization = "invalid"
            return
        }
        result.initialization = "verified"
        result.selectedBank = freeze.state.selection to selections[0]
        // 5. Report. A separate trusted head alone establishes the candidate's currency.
        val product = Work(work.limits)
        val successor = freezeBlobs(candidate.storage, layout, product.meter).manifest
        val fresh = Pin(ByteString(unitDigest(successor)), successor.size.toULong())
        if (fresh != new.manifest) {
            result.initialization = "invalid"
            return
        }
        result.export = true
        result.successorFreshness = Head(layout.instance, layout.epoch, 0uL, fresh).compare(terms.successorHead)
        // Withhold every dependent effect unless the candidate is current.
        val current = result.successorFreshness == "current" && result.sourceAdmitted && result.successorAdmitted
        result.dependentEffects = if (current) terms.effects else 0
    }
}
