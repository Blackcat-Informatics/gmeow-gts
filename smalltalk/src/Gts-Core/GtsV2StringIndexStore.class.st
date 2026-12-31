"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StringIndexStore,
	#superclass : #Object,
	#instVars : [ 'segment', 'ordinary', 'blocked', 'last', 'occurrences', 'indexes' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StringIndexStore class >> segment: ordinal [
	"The store of the string indexes of one segment of registry 3 (P5 4.6): occurrences are retained by reference as they arrive, so a comparison needs no second read of the target."
	^ self new setSegment: ordinal
]

{ #category : #initialization }
GtsV2StringIndexStore >> setSegment: ordinal [
	segment := ordinal.
	ordinary := 0.
	blocked := false.
	occurrences := OrderedCollection new.
	indexes := OrderedCollection new
]

{ #category : #accessing }
GtsV2StringIndexStore >> segment [
	^ segment
]

{ #category : #accessing }
GtsV2StringIndexStore >> indexes [
	^ indexes
]

{ #category : #recording }
GtsV2StringIndexStore >> observeType: type unit: unit doubt: doubt [
	"Advance one ordinary position, retaining the decoded blob, chunk or pack as { pack. members }."
	(type isNil or: [ type > 26 or: [ doubt ] ]) ifTrue: [ blocked := true ].
	occurrences add: { type ifNil: [ 0 ]. unit }.
	ordinary := ordinary + 1
]

{ #category : #admitting }
GtsV2StringIndexStore >> admitAt: position identifier: identifier content: content payload: payload newer: newer [
	"Check, order and compare one index; signals GtsV2EnvelopeError with the P2 reason of the first fault, and GtsV2UnknownContentCode for a content value that only a later registry version can hold. The answer is a dictionary of the index with its verdict."
	| binding failure filter order index |
	binding := self bindingOf: content newer: newer.
	failure := GtsV2PayloadGrammar firstFailureOfType: 25 content: content bytes: payload
		refusedAt: payload size + 2 registry: 3 reader: 3.
	failure ifNotNil: [ GtsV2EnvelopeError signal: failure ].
	filter := GtsV2UnitFilter fromPayload: payload.
	order := { binding at: #position. (binding at: #member) ifNil: [ -1 ] }.
	(last notNil and: [ (self order: order notAfter: last) ])
		ifTrue: [ GtsV2EnvelopeError signal: 'unordered_or_repeated' ].
	last := order.
	index := Dictionary new
		at: #segment put: segment;
		at: #position put: position;
		at: #ordinary put: ordinary;
		at: #identifier put: identifier;
		at: #binding put: binding;
		at: #filter put: filter;
		at: #status put: (self compare: binding with: filter);
		yourself.
	indexes add: index.
	^ index
]

{ #category : #private }
GtsV2StringIndexStore >> order: pair notAfter: previous [
	^ pair first < previous first or: [ pair first = previous first and: [ pair second <= previous second ] ]
]

{ #category : #private }
GtsV2StringIndexStore >> bindingOf: content newer: newer [
	"The content values of P1 3.2 in field order. A code outside its enumeration is unregistered_value, or a value of a later registry version when the segment is above the reader's version (P2-62). The option tag of the member is judged so."
	| fields position option member name algorithm digestField digest length scheme law |
	fields := content fields: 6.
	position := fields next uint.
	option := fields next.
	(option arrayPrefix: 1) next uint > 2 ifTrue: [ ^ self unknownCode: newer ].
	option optionUpTo: content end do: [ :field | member := field uint ].
	name := fields next fields: 2.
	algorithm := name next uint.
	self code: algorithm upTo: 1 newer: newer.
	digestField := name next.
	digest := digestField bytesStartingAt: (digestField byteBodyOfSize: 32).
	length := fields next uint.
	scheme := fields next uint.
	self code: scheme upTo: 1 newer: newer.
	law := fields next uint.
	self code: law upTo: 2 newer: newer.
	^ Dictionary new
		at: #position put: position;
		at: #member put: member;
		at: #digest put: digest;
		at: #length put: length;
		at: #law put: law;
		yourself
]

{ #category : #private }
GtsV2StringIndexStore >> code: code upTo: last newer: newer [
	(code between: 1 and: last) ifFalse: [ self unknownCode: (newer and: [ code > 0 ]) ]
]

{ #category : #private }
GtsV2StringIndexStore >> unknownCode: newer [
	newer ifTrue: [ ^ GtsV2UnknownContentCode signal ].
	GtsV2EnvelopeError signal: 'unregistered_value'
]

{ #category : #private }
GtsV2StringIndexStore >> compare: binding with: filter [
	"The P5-23f verdict: #verified, #unverified or #contradicted."
	| occurrence type unit member body position memberIndex |
	blocked ifTrue: [ ^ #unverified ].
	position := binding at: #position.
	memberIndex := binding at: #member.
	position >= ordinary ifTrue: [ ^ #contradicted ].
	occurrence := occurrences at: position + 1.
	type := occurrence first.
	(type = 8 or: [ type = 9 ])
		ifTrue: [ memberIndex notNil ifTrue: [ ^ #contradicted ] ]
		ifFalse: [ (type ~= 13 or: [ memberIndex isNil ]) ifTrue: [ ^ #contradicted ] ].
	unit := occurrence second.
	unit ifNil: [ ^ #unverified ].
	member := memberIndex
		ifNil: [ unit second first ]
		ifNotNil: [
			unit first ifFalse: [ ^ #unverified ].
			memberIndex >= unit second size ifTrue: [ ^ #contradicted ].
			unit second at: memberIndex + 1 ].
	(member first between: 1 and: 2) ifFalse: [ ^ #contradicted ].
	body := member fourth.
	(GtsBlake3 deriveWith: 'gts2 unit' bytes: body) = member second ifFalse: [ ^ #unverified ].
	((binding at: #digest) = member second and: [ (binding at: #length) = body size ]) ifFalse: [ ^ #contradicted ].
	^ (filter containsAll: (GtsV2UnitFilter unitKeys: body)) ifTrue: [ #verified ] ifFalse: [ #contradicted ]
]
