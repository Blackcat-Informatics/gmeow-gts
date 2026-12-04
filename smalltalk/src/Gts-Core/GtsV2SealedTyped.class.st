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

{ #category : #fields }
GtsV2SealedTyped class >> field: field role: role [
	"The role names of the clear frame shapes of P1, checked by the envelope's own routines (wrong_type, wrong_length, not_deterministic)."
	GtsV2FrameEnvelope new checkField: field role: role
]

{ #category : #parsing }
GtsV2SealedTyped class >> keysPayload: bytes newer: newer [
	"keys_payload = [ list(key_entry), list(recipient_entry) ] (P8 4.2); answers { entries. recipients } as arrays of values, or signals GtsV2EnvelopeError with the reason of the first violation in the order of its bytes."
	| walker limit finish whole fields entries recipients list |
	walker := GtsV2CborWalker on: bytes.
	limit := bytes size + 1.
	finish := [ walker itemEndAt: 1 limit: limit ]
		on: GtsV2FramingError do: [ :error | GtsV2EnvelopeError signal: 'wrong_length' ].
	whole := GtsV2Field walker: walker from: 1 to: finish.
	fields := whole fields: 2.
	entries := OrderedCollection new.
	list := fields next list.
	[ list hasNext ] whileTrue: [ | entry |
		entry := list next fields: 3.
		entries add: { self bytes: entry next size: 32. self cipherOf: entry next newer: newer. self bytes: entry next } ].
	recipients := OrderedCollection new.
	list := fields next list.
	[ list hasNext ] whileTrue: [ | entry |
		entry := list next fields: 5.
		recipients add: {
			self suiteOf: entry next newer: newer.
			self bytes: entry next size: 32.
			self bytes: entry next size: 32.
			self bytes: entry next.
			self bytes: entry next } ].
	finish = limit ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	^ { entries asArray. recipients asArray }
]

{ #category : #parsing }
GtsV2SealedTyped class >> cipherOf: field newer: newer [
	| code |
	code := field uint.
	(code = 0 or: [ newer not and: [ code ~= 1 ] ]) ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	^ code
]

{ #category : #parsing }
GtsV2SealedTyped class >> suiteOf: field newer: newer [
	^ self cipherOf: field newer: newer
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
