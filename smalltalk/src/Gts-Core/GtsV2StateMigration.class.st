"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateMigration,
	#superclass : #GtsV2StateInvalid,
	#category : #'Gts-Core'
}

{ #category : #signalling }
GtsV2StateMigration class >> reason: text [
	"A migration record that is absent, malformed or binds other pins than the admitted predecessor and the initial image (P12)."
	^ self new signal: text
]
