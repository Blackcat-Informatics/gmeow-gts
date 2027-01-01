"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2Storage,
	#superclass : #Object,
	#instVars : [ 'tag', 'codec', 'encodedCodec', 'storedCheck', 'target' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2Storage class >> read: field registry: registry reader: reader [
	"The storage form of a frame in a segment of registry version registry, for a reader of version reader. A tag or codec that the reader does not hold is unknown only in a segment above its version (P2-57)."
	^ self new read: field registry: registry reader: reader
]

{ #category : #testing }
GtsV2Storage class >> isShaped: field reader: reader [
	"Whether the storage form is inside its grammar for a reader of version reader, whatever its tag and codec are worth. A form that the reader does not hold is one item of the closed grammar."
	^ [
		| head fields tag |
		head := field typedHead: 4.
		head argument = 0 ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ].
		fields := field list.
		tag := fields next uint.
		tag caseOf: {
			[ 1 ] -> [ head argument = 1 ].
			[ 2 ] -> [
				head argument = 3 and: [
					fields next uint.
					fields next byteBodyOfSize: 16.
					true ] ] }
			otherwise: [
				(tag = 3 and: [ reader >= 3 ])
					ifTrue: [
						head argument = 2 and: [
							fields next uint.
							true ] ]
					ifFalse: [
						field checkGrammarUpTo: field end.
						true ] ] ]
		on: GtsV2EnvelopeError do: [ :error | false ]
]

{ #category : #parsing }
GtsV2Storage >> read: field registry: registry reader: reader [
	| head fields check newer reference |
	newer := registry > reader.
	"Registry version 3 adds the tag 3, stored_reference (P1 3.1a)."
	reference := reader >= 3.
	head := field typedHead: 4.
	head argument = 0 ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	fields := field list.
	tag := fields next uint.
	(tag = 3 and: [ reference and: [ registry < 3 ] ])
		ifTrue: [ GtsV2EnvelopeError signal: 'forbidden_combination' ].
	(tag = 0 or: [ newer not and: [ tag > (reference ifTrue: [ 3 ] ifFalse: [ 2 ]) ] ])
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
