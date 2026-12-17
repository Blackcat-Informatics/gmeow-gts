"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2Storage,
	#superclass : #Object,
	#instVars : [ 'tag', 'codec', 'encodedCodec', 'storedCheck', 'target' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2Storage class >> read: field newer: newer [
	^ self new read: field newer: newer reference: false
]

{ #category : #'instance creation' }
GtsV2Storage class >> read: field newer: newer reference: reference [
	"The storage form of a frame. A reader that holds the tag 3 of P1 3.1a, stored_reference, passes true for reference."
	^ self new read: field newer: newer reference: reference
]

{ #category : #parsing }
GtsV2Storage >> read: field newer: newer reference: reference [
	| head fields check |
	head := field typedHead: 4.
	head argument = 0 ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	fields := field list.
	tag := fields next uint.
	(tag = 3 and: [ reference and: [ newer not ] ])
		ifTrue: [ GtsV2EnvelopeError signal: 'forbidden_combination' ].
	(tag = 0 or: [ newer not and: [ tag > 2 ] ])
		ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	(tag = 3 and: [ reference ]) ifTrue: [
		head argument = 2 ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
		target := fields next uint.
		^ self ].
	tag = 1 ifTrue: [
		head argument = 1 ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
		^ self ].
	tag = 2 ifTrue: [
		head argument = 3 ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
		encodedCodec := fields next.
		codec := encodedCodec uint.
		(codec = 0 or: [ newer not and: [ codec ~= 1 ] ])
			ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
		check := fields next.
		storedCheck := check bytesStartingAt: (check byteBodyOfSize: 16).
		^ self ].
	field checkGrammarUpTo: field end.
	^ self
]

{ #category : #testing }
GtsV2Storage >> isReference [
	"Whether this is stored_reference (P1 3.1a), a form that a reader holding the tag has read."
	^ target notNil
]

{ #category : #accessing }
GtsV2Storage >> target [
	"The ordinary position of the target of a stored_reference."
	^ target
]

{ #category : #accessing }
GtsV2Storage >> tag [
	^ tag
]

{ #category : #accessing }
GtsV2Storage >> codecCode [
	^ tag = 2 ifTrue: [ codec ] ifFalse: [ tag ]
]

{ #category : #testing }
GtsV2Storage >> isZstd [
	^ codec = 1
]

{ #category : #validation }
GtsV2Storage >> storedMatches: field [
	| digest |
	storedCheck ifNil: [ ^ nil ].
	digest := field storedHashWithPrefix: #[129], encodedCodec encodedBytes.
	^ digest ifNotNil: [ (digest copyFrom: 1 to: 16) = storedCheck ]
]
