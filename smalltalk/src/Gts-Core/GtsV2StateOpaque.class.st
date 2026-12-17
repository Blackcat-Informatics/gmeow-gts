"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateOpaque,
	#superclass : #Error,
	#category : #'Gts-Core'
}

{ #category : #signalling }
GtsV2StateOpaque class >> reason: text [
	"A private definition whose key is absent or names another key: the state stays opaque (P12)."
	^ self new signal: text
]
