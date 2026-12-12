"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SegmentWriter,
	#superclass : #Object,
	#instVars : [ 'output', 'range', 'predecessor', 'decodedBytes', 'index', 'lengths', 'closed' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2SegmentWriter class >> structural [
	"Create a registry 3 writer. Send closeWithStructuralIndex before requesting bytes."
	^ self basicNew initializeForRegistry: 3
]

{ #category : #initialization }
GtsV2SegmentWriter >> initialize [
	self initializeForRegistry: 1
]

{ #category : #initialization }
GtsV2SegmentWriter >> initializeForRegistry: registry [
	| header |
	super initialize.
	output := ByteArray new writeStream.
	header := GtsCborWriter encode: { 1. 2. registry. 1. #(1). #(1). #(1) }.
	closed := false.
	registry = 3 ifTrue: [
		index := GtsV2CanonicalIndex new.
		lengths := OrderedCollection with: header size ].
	output nextPutAll: header.
	predecessor := GtsBlake3 deriveWith: 'gts2 header' bytes: header.
	range := GtsV2Range new.
	range add: predecessor.
	decodedBytes := 0
]

{ #category : #accessing }
GtsV2SegmentWriter >> bytes [
	(index notNil and: [ closed not ]) ifTrue: [ GtsArchiveError signal: 'missing structural index' ].
	^ output contents
]

{ #category : #writing }
GtsV2SegmentWriter >> appendType: type content: content payload: payload [
	((#(1 2 8 11) includes: type) or: [ index notNil and: [ type between: 1 and: 13 ] ])
		ifFalse: [ GtsArchiveError signal: 'unsupported segment frame type' ].
	self writeType: type content: content payload: payload
]

{ #category : #private }
GtsV2SegmentWriter >> writeType: type content: content payload: payload [
	| encoded identity digest start |
	closed ifTrue: [ GtsArchiveError signal: 'segment already closed' ].
	start := output position.
	(range leafCount < 67108864 and: [ decodedBytes + payload size <= 68719476736 ])
		ifFalse: [ GtsArchiveError signal: 'GTS v2 segment exceeds reader capacity' ].
	encoded := GtsCborWriter encode: content.
	"The content record stands at depth 2 of the envelope. A CBOR payload is a root of its own."
	((GtsV2CborWalker hasItemDeeperThan: GtsV2CborWalker nestingLimit - 1 in: encoded) or: [
		(#(1 2 3 4 5 6 7 10 11 13 15 21) includes: type) and: [
			GtsV2CborWalker hasItemDeeperThan: GtsV2CborWalker nestingLimit in: payload ] ])
		ifTrue: [ GtsArchiveError signal: 'GTS v2 item nests deeper than ', GtsV2CborWalker nestingLimit printString ].
	(payload size <= 67108864 and: [ encoded size <= 67108864 ])
		ifFalse: [ GtsArchiveError signal: 'GTS v2 frame exceeds reader capacity' ].
	digest := GtsBlake3 deriveWith: 'gts2 payload' bytes: payload.
	identity := ByteArray streamContents: [ :stream |
		GtsCborWriter write: type on: stream.
		GtsCborWriter write: type < 14 on: stream.
		GtsCborWriter write: false on: stream.
		stream nextPutAll: encoded.
		GtsCborWriter write: payload size on: stream.
		GtsCborWriter write: digest on: stream ].
	(index notNil and: [ type ~= 21 ]) ifTrue: [
		index addType: type content: encoded payload: payload ].
	predecessor := GtsBlake3 deriveWith: 'gts2 frame'
		prefix: #[135 88 32], predecessor bytes: identity from: 1 to: identity size + 1.
	output nextPutAll: #[139 2].
	output nextPutAll: identity.
	GtsCborWriter write: #(1) on: output.
	GtsCborWriter write: payload on: output.
	GtsCborWriter write: predecessor on: output.
	GtsCborWriter write: #() on: output.
	lengths ifNotNil: [ lengths add: output position - start ].
	range add: predecessor.
	decodedBytes := decodedBytes + payload size
]

{ #category : #writing }
GtsV2SegmentWriter >> commit [
	self writeType: 14 content: { range leafCount - 1. range root } payload: #[]
]

{ #category : #writing }
GtsV2SegmentWriter >> closeWithStructuralIndex [
	"Write the P5 structural index, offsets and locator. No further frame can follow."
	| start distance |
	index ifNil: [ GtsArchiveError signal: 'structural index requires registry 3' ].
	start := output position.
	self writeType: 21 content: { range leafCount - 1. predecessor }
		payload: (GtsCborWriter encode: (index structuralClaims: range root)).
	GtsCborWriter write: { 4. lengths asArray } on: output.
	distance := output position - start.
	output nextPutAll: #[16r82 3 16r1B].
	output nextPutAll: (distance asByteArrayOfSize: 8).
	closed := true
]
