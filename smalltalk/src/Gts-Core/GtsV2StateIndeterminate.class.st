"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateIndeterminate,
	#superclass : #Error,
	#category : #'Gts-Core'
}

{ #category : #signalling }
GtsV2StateIndeterminate class >> reason: text [
	"Durability or publication is uncertain (P12). Retry in recovery-only mode with unchanged bytes."
	^ self new signal: text
]
