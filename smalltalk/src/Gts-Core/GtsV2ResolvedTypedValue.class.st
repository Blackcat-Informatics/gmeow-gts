"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ResolvedTypedValue,
	#superclass : #Object,
	#instVars : [ 'lexical', 'datatype' ],
	#category : #'Gts-Core'
}

{ #category : #accessing }
GtsV2ResolvedTypedValue >> lexical [
	^ lexical
]

{ #category : #accessing }
GtsV2ResolvedTypedValue >> datatype [
	^ datatype
]

{ #category : #terms }
GtsV2ResolvedTypedValue >> chargeText: length [
]

{ #category : #terms }
GtsV2ResolvedTypedValue >> addLiteral: text datatypeIri: iri [
	lexical := text.
	datatype := iri
]
