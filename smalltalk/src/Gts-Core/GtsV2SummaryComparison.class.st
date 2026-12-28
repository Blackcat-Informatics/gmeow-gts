"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SummaryComparison,
	#superclass : #Object,
	#instVars : [ 'sources', 'range', 'membership', 'predicate', 'rangeUnknown', 'rangeFalse', 'membershipUnknown', 'membershipFalse', 'least', 'greatest', 'tested' ],
	#category : #'Gts-Core'
}

{ #category : #comparing }
GtsV2SummaryComparison class >> compare: entries from: first to: end hiddenBefore: hidden over: sources [
	"The verdicts of the claims of an admitted summary over the covered ordinary positions (P5-23c), as { range. membership }, each #verified, #unverified or #contradicted, or nil where the summary makes no such claim. The entries are { the range claim or nil. the membership claim or nil } as GtsV2MetadataGrammar answers them, and hidden is the prefix of term ids that a broken link hides at the summary."
	^ self new compare: entries from: first to: end hiddenBefore: hidden over: sources
]

{ #category : #comparing }
GtsV2SummaryComparison >> compare: entries from: first to: end hiddenBefore: hidden over: aSourceRecords [
	| identity |
	sources := aSourceRecords.
	range := entries first.
	membership := entries second.
	rangeUnknown := membershipUnknown := sources isBlocked.
	rangeFalse := membershipFalse := false.
	tested := Set new.
	sources isBlocked ifFalse: [
		range ifNotNil: [
			identity := sources resolve: range first hiddenBefore: hidden.
			rangeUnknown := identity isNil.
			(identity notNil and: [ (sources termAt: identity) first == #iri ]) ifTrue: [ predicate := identity ] ].
		first to: end - 1 do: [ :ordinary |
			((sources typeAt: ordinary) between: 2 and: 5) ifTrue: [ self compareFrameAt: ordinary ] ] ].
	(range notNil and: [ least ~= range third or: [ greatest ~= range fourth ] ]) ifTrue: [ rangeFalse := true ].
	^ {
		range ifNotNil: [ self verdictUnknown: rangeUnknown contradicted: rangeFalse ].
		membership ifNotNil: [ self verdictUnknown: membershipUnknown contradicted: membershipFalse ] }
]

{ #category : #private }
GtsV2SummaryComparison >> verdictUnknown: unknown contradicted: contradicted [
	unknown ifTrue: [ ^ #unverified ].
	^ contradicted ifTrue: [ #contradicted ] ifFalse: [ #verified ]
]

{ #category : #private }
GtsV2SummaryComparison >> compareFrameAt: ordinary [
	| record type columns |
	type := sources typeAt: ordinary.
	record := (sources isOpaqueAt: ordinary) ifFalse: [ sources recordAt: ordinary ].
	record ifNil: [
		membershipUnknown := true.
		type = 2 ifTrue: [ rangeUnknown := true ].
		^ self ].
	columns := record first third.
	1 to: columns first size do: [ :row |
		membership ifNotNil: [
			"The count column of an annotation frame names no term."
			(columns first: (columns size min: 4)) do: [ :column |
				column ifNotNil: [ (column at: row) ifNotNil: [ :id | self testMembershipOf: id in: record ] ] ] ].
		(predicate notNil and: [ type = 2 ]) ifTrue: [ self takeQuad: columns row: row in: record ] ]
]

{ #category : #private }
GtsV2SummaryComparison >> testMembershipOf: id in: record [
	| identity |
	identity := sources resolve: id in: record.
	identity ifNil: [ ^ membershipUnknown := true ].
	(tested includes: identity) ifTrue: [ ^ self ].
	tested add: identity.
	(self filterContains: (sources digestOf: identity)) ifFalse: [ membershipFalse := true ]
]

{ #category : #private }
GtsV2SummaryComparison >> filterContains: digest [
	"The membership test of P5-23b, the low bit of each filter byte first."
	| bits filter seeded |
	bits := membership first.
	filter := membership fourth.
	seeded := membership third , digest.
	0 to: membership second - 1 do: [ :index |
		| bit |
		bit := (GtsV2SealedHash sha256: (ByteArray with: index) , seeded)
			inject: 0 into: [ :value :octet | value * 256 + octet \\ bits ].
		((filter at: bit // 8 + 1) bitAnd: (1 bitShift: bit \\ 8)) = 0 ifTrue: [ ^ false ] ].
	^ true
]

{ #category : #private }
GtsV2SummaryComparison >> takeQuad: columns row: row in: record [
	"The object of a quad with the predicate of the range claim, judged on its own definition at the arrival of the row."
	| identity object value point |
	identity := sources resolve: (columns third at: row) in: record.
	identity ifNil: [ ^ rangeUnknown := true ].
	identity = predicate ifFalse: [ ^ self ].
	object := columns fourth at: row.
	(object >= record second or: [ object < record third ]) ifTrue: [ ^ rangeUnknown := true ].
	value := sources valueOf: object.
	value ifNil: [
		^ (sources isDefined: object) ifTrue: [ rangeFalse := true ] ifFalse: [ rangeUnknown := true ] ].
	value first = range second ifFalse: [ ^ rangeFalse := true ].
	point := self pointOf: value.
	(least isNil or: [ self is: point below: least ]) ifTrue: [ least := point ].
	(greatest isNil or: [ self is: greatest below: point ]) ifTrue: [ greatest := point ]
]

{ #category : #private }
GtsV2SummaryComparison >> pointOf: value [
	value first = 1 ifTrue: [ ^ { (value second ifTrue: [ 1 ] ifFalse: [ 0 ]). 0 } ].
	^ { value second. (value first = 4 ifTrue: [ value third ] ifFalse: [ 0 ]) }
]

{ #category : #private }
GtsV2SummaryComparison >> is: left below: right [
	^ left first < right first or: [ left first = right first and: [ left second < right second ] ]
]
