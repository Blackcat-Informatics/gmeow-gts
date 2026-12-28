"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CborWalker,
	#superclass : #Object,
	#instVars : [ 'bytes', 'depthLimit', 'refusedAt' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2CborWalker class >> on: bytes [
	^ self new initializeOn: bytes
]

{ #category : #'instance creation' }
GtsV2CborWalker class >> on: bytes refusedAt: position [
	"A walker that reads no byte at or after the one-based position, the first byte of an item refused for
	its depth (P1 6.3a). An item that begins before the position and does not end before it reaches it: its
	extent ends at the position, so a check that its head decides still decides. A read of the byte at the
	position or a later byte signals a GtsV2FramingError with the reason torn_tail."
	^ (self on: bytes) refusedAt: position
]

{ #category : #'instance creation' }
GtsV2CborWalker class >> nestingLimit [
	"The greatest depth of an item in any root."
	^ 1024
]

{ #category : #'instance creation' }
GtsV2CborWalker class >> on: bytes depthLimit: limit [
	^ (self on: bytes) depthLimit: limit
]

{ #category : #testing }
GtsV2CborWalker class >> hasItemDeeperThan: limit in: bytes [
	^ (self positionOfFirstItemDeeperThan: limit in: bytes) isNotNil
]

{ #category : #testing }
GtsV2CborWalker class >> positionOfFirstItemDeeperThan: limit in: bytes [
	"The one-based position of the first byte of the first item deeper than the limit, or nil. The bytes
	are a payload root of one item, which stands at depth 1 (P1 6.3a); bytes after that item are no items
	of the root and are not walked. Bytes that end or break before such an item are judged by the grammar of
	the part that owns them."
	bytes isEmpty ifTrue: [ ^ nil ].
	[ (self on: bytes depthLimit: limit) itemEndAt: 1 limit: bytes size + 1 ]
		on: GtsV2FramingError
		do: [ :error | ^ error messageText = 'nesting_depth' ifTrue: [ error refusedAt + 1 ] ].
	^ nil
]

{ #category : #accessing }
GtsV2CborWalker >> depthLimit [
	"Nil applies no bound. Otherwise the first item deeper than the limit signals a GtsV2FramingError
	with the reason nesting_depth before any other check of that item."
	^ depthLimit
]

{ #category : #accessing }
GtsV2CborWalker >> depthLimit: limit [
	depthLimit := limit
]

{ #category : #initialization }
GtsV2CborWalker >> initializeOn: aByteArray [
	bytes := aByteArray.
	^ self
]

{ #category : #parsing }
GtsV2CborWalker >> headAt: start limit: limit [
	^ (self headIfCompleteAt: start limit: (self cut: limit))
		ifNil: [ GtsV2FramingError signal: 'torn_tail' ]
]

{ #category : #accessing }
GtsV2CborWalker >> refusedAt: position [
	refusedAt := position
]

{ #category : #private }
GtsV2CborWalker >> cut: limit [
	"The exclusive limit of a read: the refusal point when it comes first."
	^ refusedAt ifNil: [ limit ] ifNotNil: [ :position | limit min: position ]
]

{ #category : #parsing }
GtsV2CborWalker >> headIfCompleteAt: start limit: limit [
	| first major additional position width value minimum |
	start >= limit ifTrue: [ ^ nil ].
	first := bytes at: start.
	major := first // 32.
	additional := first bitAnd: 31.
	position := start + 1.
	additional < 24 ifTrue: [
		^ GtsV2CborHead major: major argument: additional end: position shortest: true ].
	additional <= 27 ifTrue: [
		width := 1 bitShift: additional - 24.
		position + width > limit ifTrue: [ ^ nil ].
		value := 0.
		position to: position + width - 1 do: [ :index |
			value := (value bitShift: 8) + (bytes at: index) ].
		(major = 7 and: [ additional = 24 and: [ value < 32 ] ])
			ifTrue: [ GtsV2FramingError signal: 'undelimitable_input' ].
		minimum := #(24 256 65536 4294967296) at: additional - 23.
		^ GtsV2CborHead major: major argument: value end: position + width shortest: value >= minimum ].
	(additional = 31 and: [ (major between: 2 and: 5) or: [ major = 7 ] ])
		ifTrue: [ ^ GtsV2CborHead major: major argument: nil end: position shortest: false ].
	^ GtsV2FramingError signal: 'undelimitable_input'
]

{ #category : #parsing }
GtsV2CborWalker >> itemEndAt: start limit: limit [
	| cut |
	cut := self cut: limit.
	^ ((self itemAt: start) endUpTo: cut)
		ifNil: [
			(cut = refusedAt and: [ start < cut ])
				ifTrue: [ cut ]
				ifFalse: [ GtsV2FramingError signal: 'torn_tail' ] ]
]

{ #category : #parsing }
GtsV2CborWalker >> itemAt: start [
	^ (GtsV2CborItem walker: self at: start) depthLimit: depthLimit
]

{ #category : #accessing }
GtsV2CborWalker >> bytes [
	^ bytes
]
