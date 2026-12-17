"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateIo,
	#superclass : #Error,
	#category : #'Gts-Core'
}

{ #category : #signalling }
GtsV2StateIo class >> reason: text [
	"A read, write or durability barrier of a working file failed (P12); the outcome of a write is then unknown."
	^ self new signal: text
]
