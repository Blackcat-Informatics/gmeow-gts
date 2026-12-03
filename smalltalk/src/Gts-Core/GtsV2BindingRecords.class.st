"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2BindingRecords,
	#superclass : #Object,
	#instVars : [ 'cursor', 'registry', 'reader' ],
	#category : #'Gts-Core'
}

{ #category : #decoding }
GtsV2BindingRecords class >> firstFailureIn: bytes refusedAt: position registry: registry reader: reader [
	"The reason of the first failure, in byte order, of the records grammar of a binding payload (P3 sections
	6.3 and 9.1), or nil when the walk reaches no failure or stops at a code of a later registry version. The
	checks that need the whole payload (the count of records, the pairs of triple leaves) are not part of the
	walk. The registry is that of the segment that holds the frame: a code that no version registers is
	judged by P1 section 2.7 against the reader's declared version. A read of the byte at the one-based position or a later byte signals a GtsV2FramingError with the
	reason nesting_depth, which the caller handles."
	^ [ (self new cursor: (GtsV2PayloadCursor on: bytes refusedAt: position); registry: registry; reader: reader; yourself) walk.
		nil ]
		on: GtsV2UnknownContentCode
		do: [ :unknown | nil ]
]

{ #category : #decoding }
GtsV2BindingRecords class >> firstSuppressionFailureIn: bytes refusedAt: position registry: registry reader: reader [
	"The reason of the first failure, in byte order, of the entries grammar of a suppression payload (P3
	section 9.1), under the rules of firstFailureIn:refusedAt:registry:reader:."
	^ [ (self new cursor: (GtsV2PayloadCursor on: bytes refusedAt: position); registry: registry; reader: reader; yourself) walkSuppression.
		nil ]
		on: GtsV2UnknownContentCode
		do: [ :unknown | nil ]
]

{ #category : #initialization }
GtsV2BindingRecords >> cursor: aCursor [
	cursor := aCursor
]

{ #category : #initialization }
GtsV2BindingRecords >> registry: version [
	registry := version
]

{ #category : #initialization }
GtsV2BindingRecords >> reader: version [
	reader := version
]

{ #category : #private }
GtsV2BindingRecords >> beyondRegistry: code [
	"A code above the last that the grammar registers, which no version registers here: judged by P2 section
	2.7."
	GtsV2UnknownContentCode signalCode: code segment: registry reader: reader introduced: 0
]

{ #category : #decoding }
GtsV2BindingRecords >> walk [
	(cursor readHead: 4) timesRepeat: [
		cursor requireArray: 2.
		self leaf.
		self referent ]
]

{ #category : #decoding }
GtsV2BindingRecords >> walkSuppression [
	(cursor readHead: 4) timesRepeat: [ self suppression ]
]

{ #category : #private }
GtsV2BindingRecords >> suppression [
	"Reads one entry: a tagged record whose target is a leaf, a blob reference, a binding or the terms of a
	line followed by an optional graph leaf."
	| kind width |
	kind := self tag: 8.
	(kind = 1 or: [ kind = 3 or: [ kind = 4 ] ]) ifTrue: [ ^ self leaf ].
	kind = 5 ifTrue: [ ^ self blob ].
	kind = 8 ifTrue: [ ^ self binding ].
	width := kind = 6 ifTrue: [ 2 ] ifFalse: [ 3 ].
	cursor requireArray: width + 1.
	width timesRepeat: [ self leaf ].
	cursor readOptionDo: [ self leaf ]
]

{ #category : #private }
GtsV2BindingRecords >> binding [
	cursor requireArray: 2.
	self leaf.
	self referent
]

{ #category : #private }
GtsV2BindingRecords >> tag: last [
	"The array head and the content code of a tagged record; a code that a later registry version registers
	ends the walk."
	| size code |
	size := cursor readHead: 4.
	size = 0 ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	code := cursor readHead: 0.
	code < 1 ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	code > last ifTrue: [ self beyondRegistry: code ].
	size = 2 ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	^ code
]

{ #category : #private }
GtsV2BindingRecords >> leaf [
	| pending |
	pending := 1.
	[ pending > 0 ] whileTrue: [
		pending := pending - 1.
		self leafNode ifTrue: [ pending := pending + 3 ] ]
]

{ #category : #private }
GtsV2BindingRecords >> leafNode [
	"Reads one node of a leaf and answers whether it is a triple, which is followed by three children."
	| code |
	code := self tag: 3.
	code = 1 ifTrue: [
		cursor readHead: 0.
		^ false ].
	code = 2 ifTrue: [
		cursor requireArray: 2.
		cursor readDigest.
		cursor skip: (cursor readHead: 2).
		^ false ].
	cursor requireArray: 3.
	^ true
]

{ #category : #private }
GtsV2BindingRecords >> referent [
	| code |
	code := self tag: 3.
	code = 1 ifTrue: [ ^ self blob ].
	cursor readDigest
]

{ #category : #private }
GtsV2BindingRecords >> blob [
	| code |
	cursor requireArray: 2.
	code := cursor readHead: 0.
	code < 1 ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	code > 1 ifTrue: [ self beyondRegistry: code ].
	cursor readDigest
]
