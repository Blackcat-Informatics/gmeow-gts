"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CborWalker,
	#superclass : #Object,
	#instVars : [ 'bytes', 'depthLimit' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2CborWalker class >> on: bytes [
	^ self new initializeOn: bytes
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
	are one root: its top-level items stand at depth 1. Bytes that end or break before such an item are
	judged by the grammar of the part that owns them."
	| walker offset |
	walker := self on: bytes depthLimit: limit.
	offset := 1.
	[ offset <= bytes size ] whileTrue: [
		offset := [ walker itemEndAt: offset limit: bytes size + 1 ]
			on: GtsV2FramingError
			do: [ :error |
				^ error messageText = 'nesting_depth' ifTrue: [ error refusedAt + 1 ] ] ].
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
	^ (self headIfCompleteAt: start limit: limit)
		ifNil: [ GtsV2FramingError signal: 'torn_tail' ]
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
	^ ((self itemAt: start) endUpTo: limit)
		ifNil: [ GtsV2FramingError signal: 'torn_tail' ]
]

{ #category : #parsing }
GtsV2CborWalker >> itemAt: start [
	^ (GtsV2CborItem walker: self at: start) depthLimit: depthLimit
]

{ #category : #accessing }
GtsV2CborWalker >> bytes [
	^ bytes
]
