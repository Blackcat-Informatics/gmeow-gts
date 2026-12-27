"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateContinuation,
	#superclass : #GtsV2StateInvalid,
	#category : #'Gts-Core'
}

{ #category : #signalling }
GtsV2StateContinuation class >> reason: text [
	"A definition that does not continue the admitted predecessor: another instance or an epoch that is not the next (P12)."
	^ self new signal: text
]
