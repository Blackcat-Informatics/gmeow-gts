"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedTyped,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #fields }
GtsV2SealedTyped class >> bytes: field [
	^ field bytesStartingAt: (field byteBodyOfSize: nil)
]

{ #category : #fields }
GtsV2SealedTyped class >> bytes: field size: size [
	^ field bytesStartingAt: (field byteBodyOfSize: size)
]

{ #category : #parsing }
GtsV2SealedTyped class >> keysPayload: bytes newer: newer [
	"keys_payload = [ list(key_entry), list(recipient_entry) ] (P8 4.2); answers { entries. recipients } as arrays of values, or signals GtsV2EnvelopeError with the reason of the first violation in the order of its bytes. A cipher or a suite that only a newer segment can hold is no violation (P8-59)."
	| cursor entries recipients |
	cursor := GtsV2PayloadCursor on: bytes.
	^ [ cursor requireArray: 2.
		entries := OrderedCollection new.
		(cursor readHead: 4) timesRepeat: [
			cursor requireArray: 3.
			entries add: { cursor readByteStringOfSize: 32. self codeFrom: cursor newer: newer. cursor readByteString } ].
		recipients := OrderedCollection new.
		(cursor readHead: 4) timesRepeat: [
			cursor requireArray: 5.
			recipients add: {
				self codeFrom: cursor newer: newer.
				cursor readByteStringOfSize: 32.
				cursor readByteStringOfSize: 32.
				cursor readByteString.
				cursor readByteString } ].
		cursor requireEnd.
		{ entries asArray. recipients asArray } ]
		on: GtsV2FramingError do: [ :error | GtsV2EnvelopeError signal: 'wrong_length' ]
]

{ #category : #parsing }
GtsV2SealedTyped class >> codeFrom: cursor newer: newer [
	"A cipher or suite code; the reader holds the code 1 alone."
	| code |
	code := cursor readHead: 0.
	(code = 0 or: [ newer not and: [ code ~= 1 ] ]) ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	^ code
]

{ #category : #parsing }
GtsV2SealedTyped class >> sealedContent: field [
	"sealed_content = [ key_index: uint, ordinal: uint, sv: bytes32 ] (P8 6.1); answers { key_index. ordinal. sv }."
	| fields |
	fields := field fields: 3.
	^ { fields next uint. fields next uint. self bytes: fields next size: 32 }
]

{ #category : #parsing }
GtsV2SealedTyped class >> keysContent: field [
	"keys.content = [ entry_count, recipient_count ] (P8 4.2)."
	| fields |
	fields := field fields: 2.
	^ { fields next uint. fields next uint }
]

{ #category : #parsing }
GtsV2SealedTyped class >> padme: length [
	"P8 6.5."
	| exponent shift quantum |
	length < 2 ifTrue: [ ^ length ].
	exponent := length highBit - 1.
	shift := exponent - exponent highBit.
	quantum := 1 bitShift: shift.
	^ (length + quantum - 1) // quantum * quantum
]
