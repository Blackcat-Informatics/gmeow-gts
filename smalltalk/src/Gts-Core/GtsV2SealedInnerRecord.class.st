"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedInnerRecord,
	#superclass : #Object,
	#instVars : [ 'type', 'content', 'decodedLength', 'digest', 'storageTag', 'codec', 'payload', 'itemLength' ],
	#category : #'Gts-Core'
}

{ #category : #parsing }
GtsV2SealedInnerRecord class >> parse: plain newer: newer maxType: maxType [
	"sealed_inner of P8 6.6 from the padded plaintext P: its first item, judged by P8-32; maxType is the largest sealed_inner_type the reader's registry assigns. Signals GtsV2EnvelopeError with the reason of the first violation in the order of the bytes."
	^ self new parse: plain newer: newer maxType: maxType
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
	"The frame type of an inner type of the same label; nil for sealed_members and snapshot, which are no frame types."
	^ #(1 2 3 4 5 6 7 12 13 nil nil) at: innerType
]

{ #category : #parsing }
GtsV2SealedInnerRecord >> parse: plain newer: newer maxType: maxType [
	"The record is a root of its own (P8 7.2 DEPTH). When it holds an item at depth NESTING_LIMIT + 1, a
	violation that the bytes before that item decide stands; otherwise this signals a GtsV2FramingError with
	the reason nesting_depth (P1 6.3a, shallow findings)."
	| refusal finish |
	finish := [ (GtsV2CborWalker on: plain depthLimit: GtsV2CborWalker nestingLimit) itemEndAt: 1 limit: plain size + 1 ]
		on: GtsV2FramingError do: [ :error |
			error messageText = 'nesting_depth'
				ifTrue: [ refusal := error refusedAt + 1 ]
				ifFalse: [ GtsV2EnvelopeError signal: (error messageText = 'torn_tail' ifTrue: [ 'wrong_length' ] ifFalse: [ 'wrong_type' ]) ] ].
	refusal ifNil: [ ^ self readFields: (GtsV2CborWalker on: plain) to: finish newer: newer maxType: maxType ].
	[ self readFields: (GtsV2CborWalker on: plain refusedAt: refusal) to: plain size + 1 newer: newer maxType: maxType ]
		on: GtsV2FramingError do: [ :error | nil ].
	^ GtsV2FramingError new refusedAt: refusal - 1; signal: 'nesting_depth'
]

{ #category : #parsing }
GtsV2SealedInnerRecord >> readFields: walker to: finish newer: newer maxType: maxType [
	| fields contentField |
	itemLength := finish - 1.
	fields := (GtsV2Field walker: walker from: 1 to: finish) fields: 6.
	type := fields next uint.
	(type = 0 or: [ newer not and: [ type > maxType ] ]) ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	contentField := fields next.
	type <= 11
		ifTrue: [
			(self class contentRolesOf: type) ifNotEmpty: [ :roles |
				| parts |
				parts := contentField fields: roles size.
				roles do: [ :role | GtsV2SealedTyped field: parts next role: role ] ]
			ifEmpty: [ contentField fields: 0 ] ]
		ifFalse: [ contentField checkGrammarUpTo: contentField end ].
	content := contentField encodedBytes.
	decodedLength := fields next uint.
	digest := GtsV2SealedTyped bytes: fields next size: 32.
	self readStorage: fields next newer: newer.
	payload := GtsV2SealedTyped bytes: fields next.
	^ self
]

{ #category : #parsing }
GtsV2SealedInnerRecord >> readStorage: field newer: newer [
	| head parts |
	head := field typedHead: 4.
	head argument = 0 ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	parts := field list.
	storageTag := parts next uint.
	(storageTag = 0 or: [ newer not and: [ storageTag > 2 ] ]) ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	storageTag = 1 ifTrue: [
		head argument = 1 ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
		^ self ].
	storageTag = 2 ifTrue: [
		head argument = 2 ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
		codec := parts next uint.
		(codec = 0 or: [ newer not and: [ codec ~= 1 ] ]) ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
		^ self ].
	field checkGrammarUpTo: field end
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
