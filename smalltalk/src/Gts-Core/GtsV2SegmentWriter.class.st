"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SegmentWriter,
	#superclass : #Object,
	#instVars : [ 'output', 'range', 'predecessor', 'decodedBytes', 'index', 'lengths', 'closed', 'frames' ],
	#category : #'Gts-Core'
}

{ #category : #initialization }
GtsV2SegmentWriter >> initialize [
	"Open a registry 3 segment (P2-15). No writer option selects another registry version."
	| header |
	super initialize.
	output := ByteArray new writeStream.
	header := GtsCborWriter encode: { 1. 2. 3. 1. #(1). #(1). #(1) }.
	closed := false.
	index := GtsV2CanonicalIndex new.
	frames := OrderedCollection new.
	lengths := OrderedCollection with: header size.
	output nextPutAll: header.
	predecessor := GtsBlake3 deriveWith: 'gts2 header' bytes: header.
	range := GtsV2Range new.
	range add: predecessor.
	decodedBytes := 0
]

{ #category : #accessing }
GtsV2SegmentWriter >> bytes [
	closed ifFalse: [ GtsArchiveError signal: 'missing structural index' ].
	^ output contents
]

{ #category : #accessing }
GtsV2SegmentWriter >> prefixBytes [
	"The bytes written so far. A segment without a closing index is complete; closeWithStructuralIndex adds the optional one."
	^ output contents
]

{ #category : #writing }
GtsV2SegmentWriter >> appendType: type content: content payload: payload [
	(type between: 1 and: 13)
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
	type ~= 21 ifTrue: [ frames add: { type. encoded. payload } ].
	predecessor := GtsBlake3 deriveWith: 'gts2 frame'
		prefix: #[135 88 32], predecessor bytes: identity from: 1 to: identity size + 1.
	output nextPutAll: #[139 2].
	output nextPutAll: identity.
	GtsCborWriter write: #(1) on: output.
	GtsCborWriter write: payload on: output.
	GtsCborWriter write: predecessor on: output.
	GtsCborWriter write: #() on: output.
	lengths add: output position - start.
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
	frames do: [ :frame | index addType: frame first content: frame second payload: frame third ].
	frames := OrderedCollection new.
	start := output position.
	self writeType: 21 content: { range leafCount - 1. predecessor }
		payload: (GtsCborWriter encode: (index structuralClaims: range root)).
	GtsCborWriter write: { 4. lengths asArray } on: output.
	distance := output position - start.
	output nextPutAll: #[16r82 3 16r1B].
	output nextPutAll: (distance asByteArrayOfSize: 8).
	closed := true
]
