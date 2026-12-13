"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2UnknownContentCode,
	#superclass : #Error,
	#category : #'Gts-Core'
}

{ #category : #judging }
GtsV2UnknownContentCode class >> signalCode: code segment: segment reader: reader introduced: introduced [
	"Judge a content code above the last that registry version 1 registers, in a segment of registry version
	segment, for a reader that implements version reader (P1 section 2.7). The introduced version is the one
	that registers the code, or 0 when none does. A segment above the reader's version, and a code that the
	segment's own version registers (which the grammar does not read), end the walk without a finding by
	signalling this error. Otherwise the code is forbidden_combination when a later version that the reader
	implements registers it, and unregistered_value when none does. The value 0 is always unregistered_value."
	code < 1 ifTrue: [ ^ GtsV2EnvelopeError signal: 'unregistered_value' ].
	(segment > reader or: [ introduced > 0 and: [ introduced <= segment ] ]) ifTrue: [ ^ self signal ].
	^ GtsV2EnvelopeError signal: ((introduced > 0 and: [ introduced <= reader ])
		ifTrue: [ 'forbidden_combination' ]
		ifFalse: [ 'unregistered_value' ])
]

{ #category : #judging }
GtsV2UnknownContentCode class >> frameTypeIntroduced: code [
	"The registry version that registers a frame type above 16: keys and sealed (version 2), extension frames
	(version 3); 0 for a code that no version registers."
	(code = 17 or: [ code = 18 ]) ifTrue: [ ^ 2 ].
	^ (code between: 19 and: 24) ifTrue: [ 3 ] ifFalse: [ 0 ]
]

{ #category : #judging }
GtsV2UnknownContentCode class >> lastFrameTypeFor: version [
	^ version >= 3 ifTrue: [ 24 ] ifFalse: [ version = 2 ifTrue: [ 18 ] ifFalse: [ 16 ] ]
]
