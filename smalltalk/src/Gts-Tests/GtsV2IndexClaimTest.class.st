"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2IndexClaimTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #accessing }
GtsV2IndexClaimTest >> defaultTimeLimit [
	^ 30 minutes
]

{ #category : #private }
GtsV2IndexClaimTest >> casesOf: name [
	^ GtsV2ReadCorpus casesOf: ((GtsV2ReadCorpus root resolve: 'P5') resolve: name , '.json')
]

{ #category : #private }
GtsV2IndexClaimTest >> readOf: aCase access: access [
	"A read of the input of a case under an access, with its result built."
	| inputs capacity read |
	inputs := aCase at: 'read'.
	capacity := (aCase at: 'capacity') copy.
	capacity at: 'access' put: access.
	read := GtsV2ContentRead on: (GtsV2ReadCorpus inputOf: aCase in: 'P5').
	read capacity: (GtsV2ReadCapacity fromDictionary: capacity).
	read
		trusted: ((inputs at: 'trusted_keys' ifAbsent: [ #() ]) collect: [ :key | GtsHex decode: key ])
		held: ((inputs at: 'held_keys' ifAbsent: [ #() ]) collect: [ :key | GtsV2ReadCorpus decodeHeldKey: key ]).
	read readers: 2 registryVersion: (inputs at: 'registry_version').
	read result.
	^ read
]

{ #category : #private }
GtsV2IndexClaimTest >> pairOf: names [
	"The code and the reason of a finding of P2 5.1 and 5.2 by their names."
	^ {
		(Dictionary newFrom: { 'index_claim_failed' -> 18. 'malformed_value' -> 7. 'unknown_enumeration_value' -> 5 }) at: names first.
		(Dictionary newFrom: {
			'summary_range' -> 101. 'summary_membership' -> 102. 'source_index' -> 105. 'unknown_frame_type' -> 2.
			'out_of_range' -> 6. 'unregistered_value' -> 7. 'unordered_or_repeated' -> 8. 'not_deterministic' -> 3 }) at: names second }
]

{ #category : #private }
GtsV2IndexClaimTest >> claimFindingsOf: read [
	"The findings of an index, a summary or a content value in item order, each as { position. code. reason }."
	| found |
	found := OrderedCollection new.
	((read result seventh at: 2) first at: 17) do: [ :frame |
		(frame at: 11) do: [ :finding |
			(#(5 7 18) includes: finding first) ifTrue: [
				found add: { frame first. finding first. finding second second } ] ] ].
	^ found asArray
]

{ #category : #private }
GtsV2IndexClaimTest >> verdictsOf: read at: position [
	^ ((read wireReport claimVerdictsAt: 0) detect: [ :each | each first = position ]) third collect: [ :verdict | verdict asString ]
]

{ #category : #tests }
GtsV2IndexClaimTest >> testASummaryIsComparedWithTheRowsOfItsInterval [
	"P5-23a to P5-23c: each recorded summary, at item 3, is admitted or refused, and each of its claims is verified, left unverified or contradicted with one finding, under both accesses."
	((self casesOf: 'segment-summary') reject: [ :aCase | (aCase at: 'result') includesKey: 'plan' ]) do: [ :aCase |
		#( 'whole' 'forward' ) do: [ :access |
			| expected read |
			expected := aCase at: 'result'.
			read := self readOf: aCase access: access.
			(expected includesKey: 'range') ifTrue: [
				self assert: (self verdictsOf: read at: 3) equals: { expected at: 'range'. expected at: 'membership' } ].
			(expected includesKey: 'fold') ifTrue: [
				self
					assert: ((((read result seventh at: 2) first at: 17) detect: [ :frame | frame first = 3 ]) at: 9)
					equals: ((expected at: 'fold') = 'not_content'
						ifTrue: [ #(2) ]
						ifFalse: [ { 3. ((expected at: 'fold') second = 'malformed' ifTrue: [ 2 ] ifFalse: [ 3 ]) } ]) ].
			self
				assert: ((self claimFindingsOf: read) select: [ :finding | finding first = 3 ])
				equals: (expected at: 'finding' ifPresent: [ :names | { { 3 } , (self pairOf: names) } ] ifAbsent: [ #() ]) ] ]
]

{ #category : #tests }
GtsV2IndexClaimTest >> testASourceIndexIsComparedWithTheRecordsOfItsInterval [
	"P5-23g and P5-23h: the six families over clear records, omissions under a valid signature, each refusal of the grammar and a sealed frame before the index, under both accesses."
	(self casesOf: 'source-index') do: [ :aCase |
		#( 'whole' 'forward' ) do: [ :access |
			| expected read verdicts |
			expected := aCase at: 'result'.
			read := self readOf: aCase access: access.
			verdicts := read wireReport claimVerdictsAt: 0.
			(expected includesKey: 'verified_items') ifTrue: [
				self
					assert: ((verdicts select: [ :each | each third first == #verified ]) collect: [ :each | each first ]) asArray
					equals: (expected at: 'verified_items') asArray ].
			(expected includesKey: 'claim') ifTrue: [
				self assert: (self verdictsOf: read at: (expected at: 'item')) equals: { expected at: 'claim' } ].
			(expected includesKey: 'unknown_frame_type_items') ifTrue: [
				self
					assert: (self claimFindingsOf: read)
					equals: ((expected at: 'unknown_frame_type_items') collect: [ :item | { item. 5. 2 } ]) asArray ].
			(expected includesKey: 'findings_by_item') ifTrue: [
				self
					assert: (self claimFindingsOf: read)
					equals: ((expected at: 'findings_by_item') collect: [ :row | { row first } , (self pairOf: row allButFirst) ]) asArray ] ] ]
]
