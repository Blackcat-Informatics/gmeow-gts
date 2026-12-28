"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2RdfColumns,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #decoding }
GtsV2RdfColumns class >> readItem: bytes with: aBlock [
	"The elements of the list that is the one item of a payload, each read with aBlock in order. Bytes that remain after that item are then wrong_length: the grammar of the item comes before them (P1 3.1, ORDER OF THE FIELD CHECKS, rules (2) and (3)). Signals GtsV2EnvelopeError with the reason of the first violation, or GtsV2FramingError for an item that does not end within the bytes."
	| walker limit end elements |
	walker := GtsV2CborWalker on: bytes.
	limit := bytes size + 1.
	end := walker itemEndAt: 1 limit: limit.
	elements := self read: (GtsV2Field walker: walker from: 1 to: end) with: aBlock.
	end = limit ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	^ elements
]

{ #category : #decoding }
GtsV2RdfColumns class >> read: field with: aBlock [
	| cursor result |
	cursor := field list.
	result := OrderedCollection new.
	[ cursor hasNext ] whileTrue: [ result add: (aBlock value: cursor next) ].
	^ result asArray
]

{ #category : #decoding }
GtsV2RdfColumns class >> uints: field [
	^ self read: field with: [ :item | item uint ]
]

{ #category : #decoding }
GtsV2RdfColumns class >> body: field size: size [
	^ field bytesStartingAt: (field byteBodyOfSize: size)
]

{ #category : #decoding }
GtsV2RdfColumns class >> text: field [
	| head |
	head := field typedHead: 3.
	^ self utf8: (field bytesStartingAt: head end)
]

{ #category : #decoding }
GtsV2RdfColumns class >> utf8: bytes [
	(GtsCborText isValidUtf8: bytes from: 1 to: bytes size + 1)
		ifFalse: [ GtsV2EnvelopeError signal: 'ill_formed_term' ].
	^ bytes utf8Decoded
]

{ #category : #validation }
GtsV2RdfColumns class >> requireCount: count in: collection [
	collection size = count ifFalse: [ GtsV2EnvelopeError signal: 'inconsistent_counts' ]
]
