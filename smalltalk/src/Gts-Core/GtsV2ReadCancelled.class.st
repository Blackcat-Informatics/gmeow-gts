"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ReadCancelled,
	#superclass : #Error,
	#instVars : [ 'nested' ],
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

{ #category : #accessing }
GtsV2ReadCancelled >> nested [
	"The diagnostic { blob name. depth. stage option } of a stop inside a nested read of PF-bundle, or nil for a stop of the outer read. It stands beside the read_stopped value and is not part of its encoding."
	^ nested
]

{ #category : #accessing }
GtsV2ReadCancelled >> nested: aDiagnostic [
	nested := aDiagnostic
]
