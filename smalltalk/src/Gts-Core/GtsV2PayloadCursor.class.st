"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2PayloadCursor,
	#superclass : #Object,
	#instVars : [ 'walker', 'offset', 'limit', 'refusedAt' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2PayloadCursor class >> on: bytes [
	^ self new walker: (GtsV2CborWalker on: bytes) from: 1 to: bytes size + 1
]

{ #category : #'instance creation' }
GtsV2PayloadCursor class >> on: bytes refusedAt: position [
	"A read that needs the byte at the one-based position or a later byte signals a GtsV2FramingError
	with the reason nesting_depth; the typed grammar so decides in byte order."
	^ (self on: bytes) refusedAt: position
]

{ #category : #initialization }
GtsV2PayloadCursor >> refusedAt: position [
	refusedAt := position
]

{ #category : #private }
GtsV2PayloadCursor >> requireBefore: position [
	(refusedAt notNil and: [ position >= refusedAt ])
		ifTrue: [ GtsV2FramingError new refusedAt: refusedAt - 1; signal: 'nesting_depth' ]
]

{ #category : #initialization }
GtsV2PayloadCursor >> walker: aWalker from: first to: end [
	walker := aWalker.
	offset := first.
	limit := end.
	^ self
]

{ #category : #accessing }
GtsV2PayloadCursor >> offset [
	^ offset
]

{ #category : #accessing }
GtsV2PayloadCursor >> bytes [
	^ walker bytes
]

{ #category : #accessing }
GtsV2PayloadCursor >> fieldFrom: first [
	^ GtsV2Field walker: walker from: first to: offset
]

{ #category : #accessing }
GtsV2PayloadCursor >> sliceFrom: first to: end [
	^ (self class new walker: walker from: first to: end) refusedAt: refusedAt
]

{ #category : #validation }
GtsV2PayloadCursor >> requireEnd [
	offset = limit ifFalse: [
		self requireBefore: offset.
		GtsV2EnvelopeError signal: 'wrong_length' ]
]

{ #category : #parsing }
GtsV2PayloadCursor >> readHead: major [
	| head |
	head := self nextHead.
	head major = major ifFalse: [ GtsV2EnvelopeError signal: 'wrong_type' ].
	^ head argument
]

{ #category : #parsing }
GtsV2PayloadCursor >> readInteger [
	| head |
	head := self nextHead.
	head major = 0 ifTrue: [ ^ head argument ].
	head major = 1 ifTrue: [ ^ head argument negated - 1 ].
	^ GtsV2EnvelopeError signal: 'wrong_type'
]

{ #category : #private }
GtsV2PayloadCursor >> nextHead [
	| head |
	self requireBefore: offset.
	(offset < limit and: [ (walker bytes at: offset) = 255 ]) ifTrue: [
		GtsV2EnvelopeError signal: 'wrong_length' ].
	head := (GtsV2Field walker: walker from: offset to: limit) deterministicHead.
	offset := head end.
	^ head
]

{ #category : #parsing }
GtsV2PayloadCursor >> requireArray: arity [
	(self readHead: 4) = arity ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ]
]

{ #category : #parsing }
GtsV2PayloadCursor >> skip: length [
	offset := offset + length.
	self requireBefore: offset.
	offset > limit ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ]
]

{ #category : #parsing }
GtsV2PayloadCursor >> readDigest [
	^ self readBytesOfSize: 32
]

{ #category : #parsing }
GtsV2PayloadCursor >> readBytesOfSize: size [
	"Reads a byte string of the size and answers the position of its first byte."
	| start |
	(self readHead: 2) = size ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	start := offset.
	self skip: size.
	^ start
]

{ #category : #parsing }
GtsV2PayloadCursor >> readByteString [
	"Reads a byte string and answers its bytes."
	| length start |
	length := self readHead: 2.
	start := offset.
	self skip: length.
	^ walker bytes copyFrom: start to: offset - 1
]

{ #category : #parsing }
GtsV2PayloadCursor >> readByteStringOfSize: size [
	| start |
	start := self readBytesOfSize: size.
	^ walker bytes copyFrom: start to: offset - 1
]

{ #category : #parsing }
GtsV2PayloadCursor >> readText [
	"Reads one text and answers the position of its first octet."
	| length start |
	length := self readHead: 3.
	start := offset.
	self skip: length.
	(GtsCborText isValidUtf8: walker bytes from: start to: offset) ifFalse: [
		GtsV2EnvelopeError signal: 'wrong_type' ].
	^ start
]

{ #category : #parsing }
GtsV2PayloadCursor >> readFlag [
	| start |
	start := offset.
	self readHead: 7.
	(walker bytes at: start) = 244 ifTrue: [ ^ false ].
	(walker bytes at: start) = 245 ifTrue: [ ^ true ].
	^ GtsV2EnvelopeError signal: 'wrong_type'
]

{ #category : #parsing }
GtsV2PayloadCursor >> readClosedItem [
	"Reads one item of the closed grammar of P1-10, in the order of its bytes."
	| pending start head |
	pending := 1.
	[ pending > 0 ] whileTrue: [
		pending := pending - 1.
		start := offset.
		head := self nextHead.
		(head major between: 5 and: 6) ifTrue: [ GtsV2EnvelopeError signal: 'wrong_type' ].
		(head major = 7 and: [ ((walker bytes at: start) between: 244 and: 245) not ])
			ifTrue: [ GtsV2EnvelopeError signal: 'wrong_type' ].
		head major = 4 ifTrue: [ pending := pending + head argument ].
		head major = 2 ifTrue: [ self skip: head argument ].
		head major = 3 ifTrue: [
			offset := start.
			self readText ] ]
]

{ #category : #parsing }
GtsV2PayloadCursor >> readOptionDo: block [
	| count tag |
	count := self readHead: 4.
	count = 0 ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	tag := self readHead: 0.
	(tag between: 1 and: 2) ifFalse: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	tag = count ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	tag = 2 ifTrue: [ block value ]
]
