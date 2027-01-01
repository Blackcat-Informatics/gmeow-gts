"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StringIndexStore,
	#superclass : #Object,
	#instVars : [ 'registry', 'reader', 'segment', 'ordinary', 'lostAt', 'last', 'occurrences', 'indexes' ],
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
	occurrences := OrderedCollection new.
	indexes := OrderedCollection new
]

{ #category : #initialization }
GtsV2StringIndexStore >> registry: version reader: readerVersion [
	"The registry versions of the segment and of the reader, by which an unknown code is judged (P2-57, P2-62)."
	registry := version.
	reader := readerVersion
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
GtsV2StringIndexStore >> observeLostItem [
	"An item that is no frame, or a damaged region, stands before the next ordinary frame: from it on, the ordinary positions of the segment are unknown (P3 2.8)."
	lostAt ifNil: [ lostAt := ordinary ]
]

{ #category : #recording }
GtsV2StringIndexStore >> observeType: type unit: unit [
	"Advance one ordinary position, retaining the decoded blob, chunk or pack as { pack. members }."
	occurrences add: { type ifNil: [ 0 ]. unit }.
	ordinary := ordinary + 1
]

{ #category : #admitting }
GtsV2StringIndexStore >> admitAt: position identifier: identifier content: content payload: payload [
	"Check, order and compare one index; signals GtsV2EnvelopeError with the P2 reason of the first fault, or GtsV2UnknownContentCode at a value of a later registry version. The answer is a dictionary of the index with its verdict."
	| binding failure filter order index |
	binding := self bindingOf: content.
	failure := GtsV2PayloadGrammar firstFailureOfType: 25 content: content bytes: payload
		refusedAt: nil registry: registry reader: reader.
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
GtsV2StringIndexStore >> unknown: code [
	GtsV2UnknownContentCode signalCode: code segment: registry reader: reader introduced: 0
]

{ #category : #private }
GtsV2StringIndexStore >> bindingOf: content [
	"The content values of P1 3.2 in field order; a code outside its enumeration is judged by P2-57 and P2-62. The option tag of the member is judged so."
	| fields position option tag member name algorithm digestField digest length scheme law |
	fields := content fields: 6.
	position := fields next uint.
	option := fields next.
	tag := (option arrayPrefix: 1) next uint.
	(tag between: 1 and: 2) ifFalse: [ self unknown: tag ].
	option optionUpTo: content end do: [ :field | member := field uint ].
	name := fields next fields: 2.
	algorithm := name next uint.
	algorithm = 1 ifFalse: [ self unknown: algorithm ].
	digestField := name next.
	digest := digestField bytesStartingAt: (digestField byteBodyOfSize: 32).
	length := fields next uint.
	scheme := fields next uint.
	scheme = 1 ifFalse: [ self unknown: scheme ].
	law := fields next uint.
	(law between: 1 and: 2) ifFalse: [ self unknown: law ].
	^ Dictionary new
		at: #position put: position;
		at: #member put: member;
		at: #digest put: digest;
		at: #length put: length;
		at: #law put: law;
		yourself
]

{ #category : #private }
GtsV2StringIndexStore >> compare: binding with: filter [
	"The P5-23f verdict: #verified, #unverified or #contradicted. A target that stands after a lost item, that a lost frame may have held or that is a frame of an unknown type is unavailable; such an item or frame elsewhere changes nothing."
	| occurrence type unit member body position memberIndex |
	position := binding at: #position.
	(lostAt notNil and: [ position >= lostAt ]) ifTrue: [ ^ #unverified ].
	memberIndex := binding at: #member.
	position >= ordinary ifTrue: [ ^ #contradicted ].
	occurrence := occurrences at: position + 1.
	type := occurrence first.
	(type between: 1 and: 26) ifFalse: [ ^ #unverified ].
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
