"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CborItem,
	#superclass : #Object,
	#instVars : [ 'walker', 'pending', 'position', 'examinedEnd', 'depthLimit' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2CborItem class >> walker: aWalker at: start [
	^ self new initializeWalker: aWalker at: start
]

{ #category : #initialization }
GtsV2CborItem >> initializeWalker: aWalker at: start [
	walker := aWalker.
	pending := OrderedCollection with: (GtsV2CborContext major: 4 remaining: 1).
	position := start.
	examinedEnd := start.
	^ self
]

{ #category : #copying }
GtsV2CborItem >> postCopy [
	super postCopy.
	pending := pending collect: [ :context | context copy ]
]

{ #category : #parsing }
GtsV2CborItem >> endUpTo: limit [
	"Positions are one-based. Keep the item state if this exclusive limit cuts it."
	| bytes parent octet |
	bytes := walker bytes.
	[ position <= limit and: [ pending notEmpty ] ] whileTrue: [
		parent := pending last.
		parent isComplete
			ifTrue: [ pending removeLast ]
			ifFalse: [
				position = limit ifTrue: [ examinedEnd := limit. ^ nil ].
				octet := bytes at: position.
				examinedEnd := position + 1.
				(depthLimit notNil and: [ self refusesDepthOf: parent octet: octet ])
					ifTrue: [ GtsV2FramingError new refusedAt: position - 1; signal: 'nesting_depth' ].
				octet = 255
					ifTrue: [
						parent acceptsBreak ifFalse: [ GtsV2FramingError signal: 'undelimitable_input' ].
						pending removeLast.
						position := position + 1 ]
					ifFalse: [
						(parent acceptsHeadByte: octet)
							ifFalse: [ GtsV2FramingError signal: 'undelimitable_input' ].
						(self readChildOf: parent headByte: octet limit: limit) ifFalse: [ ^ nil ] ] ] ].
	^ (pending isEmpty and: [ position <= limit ]) ifTrue: [ position ]
]

{ #category : #accessing }
GtsV2CborItem >> depthLimit: limit [
	depthLimit := limit
]

{ #category : #private }
GtsV2CborItem >> refusesDepthOf: parent octet: octet [
	"The item that begins at this byte stands under every pending context but the root marker, and a chunk
	of an indefinite string stands beside its string. A break byte closes an item and is none."
	| depth |
	(octet = 255 and: [ parent acceptsBreak ]) ifTrue: [ ^ false ].
	depth := parent isString ifTrue: [ pending size - 1 ] ifFalse: [ pending size ].
	^ depth > depthLimit
]

{ #category : #accessing }
GtsV2CborItem >> examinedEnd [
	^ examinedEnd
]

{ #category : #private }
GtsV2CborItem >> readChildOf: parent headByte: octet limit: limit [
	| head major argument |
	"The invalid two-byte simple value is the only head error after an argument read."
	octet = 248 ifTrue: [ examinedEnd := (position + 2) min: limit ].
	head := walker headIfCompleteAt: position limit: limit.
	head ifNil: [ examinedEnd := limit. ^ false ].
	position := head end.
	examinedEnd := position.
	parent acceptChild.
	major := head major.
	argument := head argument.
	(argument isNil or: [ major between: 4 and: 6 ])
		ifTrue: [
			pending add: (GtsV2CborContext
				major: major
				remaining: (major = 6 ifTrue: [ 1 ] ifFalse: [ argument ])) ]
		ifFalse: [
			(major between: 2 and: 3) ifTrue: [ position := position + argument ] ].
	^ true
]
