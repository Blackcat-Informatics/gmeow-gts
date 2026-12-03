"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingOrder,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #comparing }
GtsV2LabellingOrder class >> compare: a with: b [
	"The order of L1 on integers, byte strings and arrays of these: lexicographic with the shorter prefix first. Answers -1, 0 or 1."
	| common |
	a isInteger ifTrue: [
		a < b ifTrue: [ ^ -1 ].
		^ a > b ifTrue: [ 1 ] ifFalse: [ 0 ] ].
	common := a size min: b size.
	1 to: common do: [ :index |
		| order |
		order := self compare: (a at: index) with: (b at: index).
		order = 0 ifFalse: [ ^ order ] ].
	a size < b size ifTrue: [ ^ -1 ].
	^ a size > b size ifTrue: [ 1 ] ifFalse: [ 0 ]
]

{ #category : #sorting }
GtsV2LabellingOrder class >> sorted: aCollection [
	"The elements in the order of compare:with:, as an Array."
	^ (aCollection asArray) sort: [ :a :b | (self compare: a with: b) <= 0 ]
]

{ #category : #sorting }
GtsV2LabellingOrder class >> sorted: aCollection by: aBlock [
	"The elements in the order of aBlock, a three-way comparison of two elements, as an Array."
	^ (aCollection asArray) sort: [ :a :b | (aBlock value: a value: b) <= 0 ]
]

{ #category : #encoding }
GtsV2LabellingOrder class >> uint64: value [
	"The eight bytes of an unsigned 64-bit integer, big endian."
	| bytes rest |
	bytes := ByteArray new: 8.
	rest := value.
	8 to: 1 by: -1 do: [ :index |
		bytes at: index put: (rest bitAnd: 255).
		rest := rest bitShift: -8 ].
	^ bytes
]
