"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ReadCancelled,
	#superclass : #Error,
	#category : #'Gts-Core'
}

{ #category : #accessing }
GtsV2ReadCancelled >> messageText [
	^ 'the caller cancelled the read'
]

{ #category : #accessing }
GtsV2ReadCancelled >> encoding [
	"The deterministic encoding of the read_stopped variant 2 of P7."
	^ GtsCborWriter encode: { 2 }
]
