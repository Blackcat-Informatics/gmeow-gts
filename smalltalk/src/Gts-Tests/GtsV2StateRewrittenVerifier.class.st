"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateRewrittenVerifier,
	#superclass : #GtsV2StateHandoffVerifier,
	#instVars : [ 'original', 'bodies' ],
	#category : #'Gts-Tests'
}

{ #category : #'instance creation' }
GtsV2StateRewrittenVerifier class >> source: source candidate: candidate terms: terms original: admission bodies: bodies [
	"A verifier that admits the candidate's release under its original admission, which the file's signature covers, and then judges the rewritten assets bodies, a collection of bodies, in place of the release's own. The rewritten pins are those of the candidate's own admission. No fixture signs a rewritten release, so the checks that follow the release admission are the ones that run."
	^ (self source: source candidate: candidate terms: terms) setOriginal: admission bodies: bodies
]

{ #category : #initialization }
GtsV2StateRewrittenVerifier >> setOriginal: anAdmission bodies: someBodies [
	original := anAdmission.
	bodies := someBodies
]

{ #category : #admission }
GtsV2StateRewrittenVerifier >> admitCandidate: raw [
	| release |
	release := GtsV2StateRelease
		admit: raw admission: original trust: terms trust view: terms view
		capacity: terms capacity work: work.
	release assets keys copy do: [ :pin | release assets removeKey: pin ].
	bodies do: [ :body | release assets at: (GtsV2StatePin of: body) put: body ].
	^ release
]
