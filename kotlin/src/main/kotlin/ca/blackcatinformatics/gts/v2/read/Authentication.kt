// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package ca.blackcatinformatics.gts.v2.read

import ca.blackcatinformatics.gts.ByteString

/** P6 coverage and authentication over checked v2 frame links and commits. */

private const val UNCOUNTED_FRAME_TYPE = 15uL

enum class Authenticity {
    AUTHENTICATED,
    PARTLY_AUTHENTICATED,
    UNAUTHENTICATED,
    ;

    val text: String get() = name.lowercase()
}

data class AuthenticationFrame(
    val position: Int,
    val frameType: ULong?,
    val link: FrameLink,
    val signatures: List<Signature>? = null,
    val transparent: Boolean = false,
    val detached: Boolean = false,
    val validCommit: Boolean = false,
)

data class SignatureResult(
    val outcome: SignatureOutcome,
    val algorithm: ULong,
    val keyId: ByteString,
    val coverageFirst: Int,
    val coverageEnd: Int,
    val authenticated: Boolean,
)

data class SegmentAuthentication(
    val signatures: List<Pair<Int, List<SignatureResult>>>,
    val authenticatedPositions: Set<Int>,
    val authenticatedFrames: Int,
    val authenticity: Authenticity,
)

/**
 * Judges frame signatures and computes authentication in one segment. Supply frames in item order,
 * including broken ordinary links. Commit validity is the P5 count, root, grammar, and link verdict.
 * Registry versions held here retire no hash or signature algorithm.
 */
fun authenticateSegment(
    opener: ByteArray,
    frames: Iterable<AuthenticationFrame>,
    verifier: SignatureVerifier,
    budget: WorkBudget? = null,
): SegmentAuthentication {
    return authentication(frames, verifier) { _, signature, subject, _ -> verifier.verify(signature, opener, subject.bytes, budget) }
}

internal fun authentication(
    frames: Iterable<AuthenticationFrame>, verifier: SignatureVerifier,
    outcomeAt: (Int, Signature, ByteString, Int) -> SignatureOutcome,
): SegmentAuthentication {
    val signatureResults = ArrayList<Pair<Int, List<SignatureResult>>>()
    val ordinary = ArrayList<Pair<AuthenticationFrame, Int>>()
    val runEnds = HashMap<Int, Int>()
    var runFirst = 0
    var lastCommit = -1
    for (frame in frames) {
        if (frame.transparent) continue
        val position = ordinary.size
        val identifier = frame.link.effectiveIdentifier
        if (identifier == null) {
            runFirst = position
            continue
        }
        val holds = frame.link.state != LinkState.BROKEN
        if (frame.detached) runFirst = position
        ordinary.add(Pair(frame, runFirst))
        val results = ArrayList<SignatureResult>()
        for ((record, signature) in frame.signatures.orEmpty().withIndex()) {
            val outcome = outcomeAt(frame.position, signature, identifier, record)
            val covered = holds && outcome.status == SignatureStatus.VALID
            val trusted = covered && verifier.trusts(signature.keyId.bytes)
            val authenticated = trusted && (frame.frameType != COMMIT || frame.validCommit)
            results.add(
                SignatureResult(
                    outcome,
                    signature.algorithm,
                    signature.keyId,
                    if (covered) runFirst else position,
                    if (covered) position + 1 else position,
                    authenticated,
                ),
            )
            if (authenticated) {
                if (frame.frameType == COMMIT) lastCommit = position else runEnds[runFirst] = position + 1
            }
        }
        if (results.isNotEmpty() || (frame.frameType == COMMIT && frame.signatures != null)) signatureResults.add(Pair(frame.position, results))
        if (!holds) runFirst = position + 1
    }

    val authenticatedPositions = HashSet<Int>()
    var counted = 0
    var authenticatedFrames = 0
    for ((position, entry) in ordinary.withIndex()) {
        val (frame, start) = entry
        val authenticated = frame.link.state != LinkState.BROKEN && (position <= lastCommit || position < (runEnds[start] ?: 0))
        if (authenticated) authenticatedPositions.add(frame.position)
        if (frame.frameType != UNCOUNTED_FRAME_TYPE) {
            counted += 1
            if (authenticated) authenticatedFrames += 1
        }
    }
    var authenticity = Authenticity.UNAUTHENTICATED
    if (authenticatedFrames != 0) {
        authenticity = if (counted == authenticatedFrames) Authenticity.AUTHENTICATED else Authenticity.PARTLY_AUTHENTICATED
    }
    return SegmentAuthentication(signatureResults, authenticatedPositions, authenticatedFrames, authenticity)
}
