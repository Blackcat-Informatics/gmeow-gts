"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedInnerRecord,
	#superclass : #Object,
	#instVars : [ 'type', 'content', 'decodedLength', 'digest', 'storageTag', 'codec', 'payload', 'itemLength', 'cursor' ],
	#category : #'Gts-Core'
}

{ #category : #parsing }
GtsV2SealedInnerRecord class >> parse: plain registry: registry reader: reader refusedAt: position [
	"sealed_inner of P8 6.6 from the padded plaintext P: its first item, judged by P8-32 in the order of its bytes for a segment of version registry and a reader of version reader. Signals GtsV2EnvelopeError with the reason of the first violation, or GtsV2FramingError with the reason nesting_depth where the item reaches the one-based position, that of the first item above the depth of the reader, before any violation. A nil position bounds no depth."
	^ self new parse: plain registry: registry reader: reader refusedAt: position
]

{ #category : #constants }
GtsV2SealedInnerRecord class >> lastTypeFor: version [
	"The last sealed_inner_type that a registry version assigns: snapshot is of version 3 (P8 6.8)."
	^ version >= 3 ifTrue: [ 11 ] ifFalse: [ 10 ]
]

{ #category : #constants }
GtsV2SealedInnerRecord class >> contentRolesOf: type [
	"The shape of the content record of each inner type (P8 3.2): that of the frame type of the same label, the member index and the snapshot."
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
	"The frame type of an inner type of the same label; nil for sealed_members and snapshot, which are no frame types."
	^ #(1 2 3 4 5 6 7 12 13 nil nil) at: innerType
]

{ #category : #parsing }
GtsV2SealedInnerRecord >> parse: plain registry: registry reader: reader refusedAt: position [
	| start |
	cursor := GtsV2PayloadCursor on: plain refusedAt: position.
	[
		cursor requireArray: 6.
		type := cursor readHead: 0.
		self checkTypeFor: registry reader: reader.
		start := cursor offset.
		type <= (self class lastTypeFor: reader)
			ifTrue: [ self readContent ]
			ifFalse: [ cursor readClosedItem ].
		content := plain copyFrom: start to: cursor offset - 1.
		decodedLength := cursor readHead: 0.
		start := cursor readDigest.
		digest := plain copyFrom: start to: start + 31.
		self readStorageNewer: registry > reader reader: reader.
		payload := self readOctets ]
		on: GtsV2FramingError
		do: [ :error |
			error messageText = 'nesting_depth' ifTrue: [ error pass ].
			GtsV2EnvelopeError signal: 'wrong_length' ].
	itemLength := cursor offset - 1.
	cursor := nil.
	^ self
]

{ #category : #parsing }
GtsV2SealedInnerRecord >> checkTypeFor: registry reader: reader [
	"P8-32, P2-57 and P2-63: an inner type that no version up to that of the reader holds is unknown in a newer segment alone; one that the reader holds and the version of the segment does not is a forbidden combination."
	type = 0 ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	(registry > reader or: [ type <= (self class lastTypeFor: registry) ]) ifTrue: [ ^ self ].
	GtsV2EnvelopeError signal: (type <= (self class lastTypeFor: reader)
		ifTrue: [ 'forbidden_combination' ]
		ifFalse: [ 'unregistered_value' ])
]

{ #category : #parsing }
GtsV2SealedInnerRecord >> readContent [
	"The shape of the content record of a type that the reader holds. Its values are judged at step 10 of P8 7.2."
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
				(cursor readHead: 0) = 1
					ifTrue: [ cursor readDigest ]
					ifFalse: [ self readOctets ] ].
			[ #media ] -> [ self readMediaOption ] } ]
]

{ #category : #parsing }
GtsV2SealedInnerRecord >> readMediaOption [
	| count tag |
	count := cursor readHead: 4.
	count = 0 ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	tag := cursor readHead: 0.
	(tag between: 1 and: 2) ifFalse: [ ^ count - 1 timesRepeat: [ cursor readClosedItem ] ].
	tag = count ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	tag = 2 ifTrue: [ cursor readText ]
]

{ #category : #parsing }
GtsV2SealedInnerRecord >> readStorageNewer: newer reader: reader [
	"sealed_storage of P8 6.6. A tag or codec that the reader does not hold is unknown in a newer segment alone, and is judged at step 9 of P8 7.2 (P8-32). A reader of registry version 3 holds the reference form, which no sealed_inner admits (P1-40b)."
	| count |
	count := cursor readHead: 4.
	count = 0 ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	storageTag := cursor readHead: 0.
	(storageTag = 3 and: [ reader >= 3 ]) ifTrue: [ GtsV2EnvelopeError signal: 'forbidden_combination' ].
	(storageTag = 0 or: [ newer not and: [ storageTag > 2 ] ]) ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	storageTag > 2 ifTrue: [ ^ count - 1 timesRepeat: [ cursor readClosedItem ] ].
	count = storageTag ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	storageTag = 1 ifTrue: [ ^ self ].
	codec := cursor readHead: 0.
	(codec = 0 or: [ newer not and: [ codec ~= 1 ] ]) ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ]
]

{ #category : #parsing }
GtsV2SealedInnerRecord >> readOctets [
	| length start |
	length := cursor readHead: 2.
	start := cursor offset.
	cursor skip: length.
	^ cursor bytes copyFrom: start to: start + length - 1
]

{ #category : #testing }
GtsV2SealedInnerRecord >> envelopeProblemFor: reader [
	"The rules of P8-33 that read the fields of the envelope alone, judged after the padding (P8 7.2, step 8): the reason of the first violation, or nil. Only a reader that holds the snapshot type refuses its compressed storage (P8-66)."
	(type = 8 and: [ decodedLength > 0 ]) ifTrue: [ ^ 'out_of_range' ].
	(storageTag = 2 and: [ decodedLength = 0 or: [ type = 11 and: [ (self class lastTypeFor: reader) >= 11 ] ] ]) ifTrue: [ ^ 'forbidden_combination' ].
	^ nil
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
