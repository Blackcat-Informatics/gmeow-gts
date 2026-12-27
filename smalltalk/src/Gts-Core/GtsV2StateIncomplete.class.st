"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateIncomplete,
	#superclass : #Error,
	#category : #'Gts-Core'
}

{ #category : #signalling }
GtsV2StateIncomplete class >> reason: text [
	"A working file shorter than its fixed extent; the caller may retry with a complete snapshot (P12)."
	^ self new signal: text
]
