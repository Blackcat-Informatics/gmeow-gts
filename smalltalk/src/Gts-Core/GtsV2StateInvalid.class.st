"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateInvalid,
	#superclass : #Error,
	#category : #'Gts-Core'
}

{ #category : #signalling }
GtsV2StateInvalid class >> reason: text [
	"An invalid state field, record or image (P12)."
	^ self new signal: text
]
