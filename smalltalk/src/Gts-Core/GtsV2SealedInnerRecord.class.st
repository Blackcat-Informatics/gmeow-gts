"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedInnerRecord,
	#superclass : #Object,
	#instVars : [ 'type', 'content', 'decodedLength', 'digest', 'storageTag', 'codec', 'payload', 'itemLength', 'known', 'cursor' ],
	#category : #'Gts-Core'
}

{ #category : #parsing }
GtsV2SealedInnerRecord class >> parse: plain registry: registry reader: reader [
	"sealed_inner of P8 6.6 from the padded plaintext P, judged by P8-32 in the order of its bytes, in a segment of
	the registry version for a reader of the reader version. The first item of P is a root for the nesting bound
	of a reader of version 3 or later (P8 7.2, DEPTH). Signals GtsV2EnvelopeError with the reason of the first
	violation, wrong_length when P holds no complete item, and GtsV2FramingError with the reason nesting_depth
	when an item deeper than the bound comes before any violation."
	^ self new parse: plain registry: registry reader: reader
]

{ #category : #constants }
GtsV2SealedInnerRecord class >> contentRolesOf: type [
	"The content record of each inner type (P8 3.2): that of the frame type of the same label, the member index and the snapshot."
	^ #(
		#(#uint #runs #uint #uint)
		#(#uint #uint)
		#(#uint #uint)
		#(#uint #uint)
		#(#uint)
		#(#uint)
		#(#uint)
		#(#name #uint #media)
		#(#uint #uint)
		#(#uint #uint)
		#()) at: type
]

{ #category : #constants }
GtsV2SealedInnerRecord class >> frameTypeOf: innerType [
	"The frame type of an inner type of the same label; nil for sealed_members, which is no frame type."
	^ #(1 2 3 4 5 6 7 12 13 nil 19) at: innerType
]

{ #category : #parsing }
GtsV2SealedInnerRecord >> parse: plain registry: registry reader: reader [
	| walker refusal start |
	walker := GtsV2CborWalker on: plain depthLimit: (reader >= 3 ifTrue: [ GtsV2CborWalker nestingLimit ]).
	itemLength := [ (walker itemEndAt: 1 limit: plain size + 1) - 1 ]
		on: GtsV2FramingError do: [ :error |
			error messageText = 'nesting_depth' ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
			refusal := error refusedAt + 1.
			plain size ].
	cursor := GtsV2PayloadCursor on: (plain copyFrom: 1 to: itemLength) refusedAt: refusal.
	cursor requireArray: 6.
	type := cursor readHead: 0.
	self judgeType: registry reader: reader.
	start := cursor offset.
	known ifTrue: [ self readContent ] ifFalse: [ cursor readClosedItem ].
	content := (cursor fieldFrom: start) encodedBytes.
	decodedLength := cursor readHead: 0.
	digest := cursor readByteStringOfSize: 32.
	self readStorageNewer: registry > reader reader: reader.
	payload := cursor readByteString.
	cursor := nil.
	^ self
]

{ #category : #private }
GtsV2SealedInnerRecord >> judgeType: registry reader: reader [
	"Registry version 3 assigns the type 11, snapshot (P8 6.8)."
	known := (type between: 1 and: 10) or: [ type = 11 and: [ reader >= 3 ] ].
	(known and: [ type = 11 and: [ registry < 3 ] ]) ifTrue: [ GtsV2EnvelopeError signal: 'forbidden_combination' ].
	(known or: [ type > 0 and: [ registry > reader ] ]) ifFalse: [ GtsV2EnvelopeError signal: 'unregistered_value' ]
]

{ #category : #private }
GtsV2SealedInnerRecord >> readContent [
	"The shape of the content record. Its values are judged at step 10, as those of a clear frame are."
	| roles |
	roles := self class contentRolesOf: type.
	cursor requireArray: roles size.
	roles do: [ :role |
		role caseOf: {
			[ #uint ] -> [ cursor readHead: 0 ].
			[ #runs ] -> [
				(cursor readHead: 4) timesRepeat: [
					cursor requireArray: 2.
					2 timesRepeat: [ cursor readHead: 0 ] ] ].
			[ #name ] -> [
				cursor requireArray: 2.
				(cursor readHead: 0) = 1 ifTrue: [ cursor readDigest ] ifFalse: [ cursor readByteString ] ].
			[ #media ] -> [ self readMedia ] } ]
]

{ #category : #private }
GtsV2SealedInnerRecord >> readMedia [
	| size tag |
	size := cursor readHead: 4.
	size = 0 ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	tag := cursor readHead: 0.
	(tag between: 1 and: 2) ifFalse: [ ^ size - 1 timesRepeat: [ cursor readClosedItem ] ].
	tag = size ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	tag = 2 ifTrue: [ cursor readText ]
]

{ #category : #parsing }
GtsV2SealedInnerRecord >> readStorageNewer: newer reader: reader [
	"sealed_storage of P8 6.6. The tag 3 is the stored_reference of a reader of registry version 3, which no inner record has (P8-32)."
	| size |
	size := cursor readHead: 4.
	size = 0 ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	storageTag := cursor readHead: 0.
	(storageTag = 3 and: [ reader >= 3 ]) ifTrue: [ GtsV2EnvelopeError signal: 'forbidden_combination' ].
	(storageTag = 0 or: [ newer not and: [ storageTag > 2 ] ]) ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	storageTag > 2 ifTrue: [ ^ size - 1 timesRepeat: [ cursor readClosedItem ] ].
	size = storageTag ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	storageTag = 2 ifTrue: [
		codec := cursor readHead: 0.
		(codec = 0 or: [ newer not and: [ codec ~= 1 ] ]) ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ] ]
]

{ #category : #testing }
GtsV2SealedInnerRecord >> isKnown [
	"Whether the reader holds the inner type; another one is judged at step 10 (P8-33)."
	^ known
]

{ #category : #testing }
GtsV2SealedInnerRecord >> isSnapshot [
	^ known and: [ type = 11 ]
]

{ #category : #accessing }
GtsV2SealedInnerRecord >> type [
	^ type
]

{ #category : #accessing }
GtsV2SealedInnerRecord >> content [
	^ content
]

{ #category : #accessing }
GtsV2SealedInnerRecord >> decodedLength [
	^ decodedLength
]

{ #category : #accessing }
GtsV2SealedInnerRecord >> digest [
	^ digest
]

{ #category : #accessing }
GtsV2SealedInnerRecord >> storageTag [
	^ storageTag
]

{ #category : #accessing }
GtsV2SealedInnerRecord >> codec [
	^ codec
]

{ #category : #accessing }
GtsV2SealedInnerRecord >> payload [
	^ payload
]

{ #category : #accessing }
GtsV2SealedInnerRecord >> itemLength [
	^ itemLength
]
