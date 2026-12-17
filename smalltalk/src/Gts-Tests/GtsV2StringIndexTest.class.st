"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StringIndexTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #accessing }
GtsV2StringIndexTest >> defaultTimeLimit [
	^ 30 minutes
]

{ #category : #private }
GtsV2StringIndexTest >> cases [
	^ GtsV2ReadCorpus casesOf: GtsV2ReadCorpus root / 'P5' / 'string-index.json'
]

{ #category : #private }
GtsV2StringIndexTest >> bytesOf: name [
	^ (GtsV2ReadCorpus root / 'P5' / name) binaryReadStreamDo: [ :stream | stream upToEnd ]
]

{ #category : #private }
GtsV2StringIndexTest >> readOf: aCase bytes: bytes capacity: limits [
	"A read of the bytes under the inputs of the case, answered after its result is built."
	| inputs read |
	inputs := aCase at: 'read'.
	read := GtsV2ContentRead on: bytes.
	read capacity: (GtsV2ReadCapacity fromDictionary: limits).
	read
		trusted: ((inputs at: 'trusted_keys' ifAbsent: [ #() ]) collect: [ :key | GtsHex decode: key ])
		held: ((inputs at: 'held_keys' ifAbsent: [ #() ]) collect: [ :key | GtsV2ReadCorpus decodeHeldKey: key ]).
	read readers: 2 registryVersion: (inputs at: 'registry_version').
	read holdsReferenceEncoder: false.
	read result.
	^ read
]

{ #category : #private }
GtsV2StringIndexTest >> trustedOf: aCase [
	^ (((aCase at: 'read') at: 'trusted_keys' ifAbsent: [ #() ]) collect: [ :key | GtsHex decode: key ]) asArray
]

{ #category : #private }
GtsV2StringIndexTest >> heldOf: aCase [
	^ (((aCase at: 'read') at: 'held_keys' ifAbsent: [ #() ]) collect: [ :key | GtsV2ReadCorpus decodeHeldKey: key ]) asArray
]

{ #category : #private }
GtsV2StringIndexTest >> targetOf: plan [
	"The target tuple of a recorded selection with its digest as bytes."
	| name |
	name := plan third.
	^ { plan first. plan second asArray. { name first. GtsHex decode: name second }. plan fourth }
]

{ #category : #private }
GtsV2StringIndexTest >> hexed: value [
	(value isKindOf: ByteArray) ifTrue: [ ^ GtsHex encode: value ].
	value isArray ifTrue: [ ^ value collect: [ :item | self hexed: item ] ].
	^ value
]

{ #category : #private }
GtsV2StringIndexTest >> unitIn: bytes target: target [
	"The exact decoded unit bytes of the occurrence that the target names, as the wire read delivers them."
	| ordinary body |
	ordinary := -1.
	(GtsV2Wire inspect: bytes budget: (GtsV2ReadCapacity default payloadBudget registryVersion: 3; yourself))
		eventsDo: [ :event |
			(event frame notNil and: [ event frame isTransparent not and: [ event effectiveIdentifier notNil ] ]) ifTrue: [
				ordinary := ordinary + 1.
				ordinary = target first ifTrue: [
					| members |
					members := GtsV2BlobFold membersOfFrameType: event frameType content: event frame content bytes: event payload decoded.
					body := (target second size = 2 ifTrue: [ members at: target second second + 1 ] ifFalse: [ members first ]) fourth ] ] ]
		retainDecoded: true.
	^ body
]

{ #category : #private }
GtsV2StringIndexTest >> offsetsOf: literal in: data [
	^ (1 to: data size) select: [ :start |
		start + literal size - 1 <= data size and: [
			(1 to: literal size) allSatisfy: [ :index | (data at: start + index - 1) = (literal at: index) ] ] ]
		thenCollect: [ :start | start - 1 ]
]

{ #category : #private }
GtsV2StringIndexTest >> planFailuresOfCase: aCase limits: limits data: bytes [
	"The selections of the case against the retained evidence of its read, and the scans that the plans stand for."
	| expected evidence evidenceBytes failures scans |
	failures := OrderedCollection new.
	expected := aCase at: 'result'.
	evidenceBytes := self bytesOf: (aCase at: 'evidence_file' ifAbsent: [ aCase at: 'input_file' ]).
	evidence := self readOf: aCase bytes: evidenceBytes capacity: limits.
	scans := OrderedCollection new.
	(expected at: 'plans' ifAbsent: [ #() ]) doWithIndex: [ :row :number |
		| literal target actual |
		literal := GtsHex decode: (row at: 'literal_hex').
		target := self targetOf: ((row at: 'plan') at: 2).
		actual := evidence
			selectStringIndexInSegment: 0 target: target literal: literal probeLimit: (row at: 'probe_limit')
			bytes: bytes capacity: (GtsV2ReadCapacity fromDictionary: limits)
			trusted: (self trustedOf: aCase) held: (self heldOf: aCase).
		(self hexed: actual) = (row at: 'plan') asArray
			ifFalse: [ failures add: 'plan ', number printString, ' ', (self hexed: actual) printString ].
		(expected includesKey: 'scan_offsets') ifTrue: [
			scans add: (self offsetsOf: literal in: (self unitIn: bytes target: target)) asArray ] ].
	(expected includesKey: 'scan_offsets') ifTrue: [
		scans asArray = ((expected at: 'scan_offsets') collect: [ :each | each asArray ]) asArray
			ifFalse: [ failures add: 'scan_offsets ', scans asArray printString ] ].
	(expected includesKey: 'stream_order') ifTrue: [
		| plans joined |
		plans := expected at: 'plans'.
		joined := (expected at: 'stream_order') inject: ByteArray new into: [ :all :each |
			all , (self unitIn: bytes target: (self targetOf: ((plans at: each + 1) at: 'plan') second)) ].
		(self offsetsOf: (GtsHex decode: (plans first at: 'literal_hex')) in: joined) asArray = (expected at: 'stream_match_offsets') asArray
			ifFalse: [ failures add: 'stream_match_offsets' ] ].
	^ failures
]

{ #category : #private }
GtsV2StringIndexTest >> frameAt: position in: result [
	^ (((result seventh at: 2) first at: 17) detect: [ :frame | frame first = position ])
]

{ #category : #private }
GtsV2StringIndexTest >> findingNamed: names [
	"The code and reason of a finding as the numbers of P2 5.1 and 5.2."
	| codes reasons |
	codes := Dictionary new
		at: 'index_claim_failed' put: 18; at: 'malformed_value' put: 7;
		at: 'unknown_enumeration_value' put: 5; at: 'exceeds_capacity' put: 20;
		at: 'damaged_frame' put: 13; yourself.
	reasons := Dictionary new
		at: 'string_index' put: 104; at: 'decoded_size' put: 30; at: 'unknown_frame_type' put: 2;
		at: 'wrong_length' put: 5; at: 'out_of_range' put: 6; at: 'unregistered_value' put: 7;
		at: 'unordered_or_repeated' put: 8; at: 'forbidden_combination' put: 10; yourself.
	^ { codes at: names first. reasons at: names second }
]

{ #category : #private }
GtsV2StringIndexTest >> findingsOf: frame [
	"The findings of the frame record other than the uncommitted tail and the signature findings of the verifier (P6), as { code. reason code or nil. subject or nil }."
	^ ((frame at: 11) reject: [ :finding | #(17 40 41) includes: finding first ]) collect: [ :finding |
		{ finding first.
			finding second size = 2 ifTrue: [ finding second second ].
			finding third size = 2 ifTrue: [ finding third second ] } ]
]

{ #category : #private }
GtsV2StringIndexTest >> foldNamed: expected [
	^ expected = 'not_content' ifTrue: [ #(2) ] ifFalse: [ { 3. #('damaged' 'malformed' 'unknown_frame_type') indexOf: expected second } ]
]

{ #category : #private }
GtsV2StringIndexTest >> failuresOfCase: aCase [
	"The differences between a read of a case, under its whole-access capacity, and its expected result."
	| expected failures read result bytes item frame findings |
	failures := OrderedCollection new.
	expected := aCase at: 'result'.
	bytes := self bytesOf: (aCase at: 'input_file').
	(aCase at: 'capacities_read') do: [ :limits |
		(limits at: 'access') = 'whole' ifTrue: [
			read := self readOf: aCase bytes: bytes capacity: limits.
			result := read result.
			item := expected at: 'item' ifAbsent: [ nil ].
			item ifNotNil: [
				frame := self frameAt: item in: result.
				(expected includesKey: 'claim') ifTrue: [
					((read stringIndexesAt: 0) detect: [ :index | (index at: #position) = item ] ifNone: [ nil ])
						ifNil: [ failures add: 'no claim at ', item printString ]
						ifNotNil: [ :index |
							(index at: #status) asString = (expected at: 'claim')
								ifFalse: [ failures add: 'claim ', (index at: #status) asString ] ] ].
				(expected includesKey: 'fold') ifTrue: [
					(frame at: 9) = (self foldNamed: (expected at: 'fold'))
						ifFalse: [ failures add: 'fold ', (frame at: 9) printString ] ].
				(expected includesKey: 'signature') ifTrue: [
					((frame at: 8) first first = 1) = ((expected at: 'signature') = 'valid')
						ifFalse: [ failures add: 'signature ', (frame at: 8) printString ] ].
				findings := self findingsOf: frame.
				(expected includesKey: 'finding')
					ifTrue: [
						| names want |
						names := expected at: 'finding'.
						want := (self findingNamed: names) , { names size > 2 ifTrue: [ names third ] }.
						(findings size = 1 and: [ findings first first = want first and: [ findings first second = want second
							and: [ want third isNil or: [ findings first third = want third ] ] ] ])
							ifFalse: [ failures add: 'findings ', findings printString ] ]
					ifFalse: [ findings isEmpty ifFalse: [ failures add: 'findings ', findings printString ] ] ].
			(self planFailuresOfCase: aCase limits: limits data: bytes) do: [ :failure | failures add: failure ].
			(expected includesKey: 'verified_items') ifTrue: [
				(((read stringIndexesAt: 0) select: [ :index | (index at: #status) = #verified ])
					collect: [ :index | index at: #position ]) asArray = (expected at: 'verified_items') asArray
					ifFalse: [ failures add: 'verified_items' ] ].
			(expected includesKey: 'findings_by_item') ifTrue: [
				| actual |
				actual := OrderedCollection new.
				((result seventh at: 2) first at: 17) do: [ :each |
					(self findingsOf: each) do: [ :found |
						(#(7 18) includes: found first) ifTrue: [ actual add: { each first. found first. found second } ] ] ].
				actual asArray = ((expected at: 'findings_by_item') collect: [ :row |
					{ row first } , (self findingNamed: row allButFirst) ])
					ifFalse: [ failures add: 'findings_by_item ', actual asArray printString ] ] ] ].
	^ failures
]

{ #category : #tests }
GtsV2StringIndexTest >> testReadCasesGiveTheRecordedClaimsFoldsAndFindings [
	"P5-23d to P5-23f: every read case of the string-index vector, read whole, verifies, contradicts or leaves unverified each index as recorded. The forward access is not implemented by this engine."
	| failures |
	failures := OrderedCollection new.
	(self cases select: [ :aCase | aCase includesKey: 'read' ]) do: [ :aCase |
		(self failuresOfCase: aCase) do: [ :failure | failures add: (aCase at: 'label'), ': ', failure ] ].
	self assert: failures isEmpty description: failures printString
]

{ #category : #tests }
GtsV2StringIndexTest >> testUnitKeysAreTheDistinctGramsAndWindowWinners [
	"P5-23e: the keys of each recorded unit in ascending order."
	(self cases select: [ :aCase | aCase includesKey: 'input' ]) do: [ :aCase |
		| keys |
		keys := GtsV2UnitFilter unitKeys: (GtsHex decode: ((aCase at: 'input') at: 'bytes_hex')).
		self
			assert: (keys collect: [ :key | | digits | digits := (key printStringBase: 16) asLowercase. (String new: 16 - digits size withAll: $0) , digits ]) = ((aCase at: 'result') at: 'keys') asArray
			description: (aCase at: 'label') ]
]

{ #category : #tests }
GtsV2StringIndexTest >> testSelectionNeedsTheExactEvidenceInputsAndAWellFormedTarget [
	"P7 3.9b, inputs: evidence of a read of other bytes, keys or capacity proves nothing, and a target that is not a tuple is refused."
	| aCase bytes limits evidence row target literal select |
	aCase := self cases detect: [ :each | (each at: 'label') = 'plain' ].
	limits := (aCase at: 'capacities_read') first.
	bytes := self bytesOf: (aCase at: 'input_file').
	evidence := self readOf: aCase bytes: bytes capacity: limits.
	row := ((aCase at: 'result') at: 'plans') first.
	target := self targetOf: ((row at: 'plan') at: 2).
	literal := GtsHex decode: (row at: 'literal_hex').
	select := [ :data :aTarget :trusted :held |
		(evidence
			selectStringIndexInSegment: 0 target: aTarget literal: literal probeLimit: 1
			bytes: data capacity: (GtsV2ReadCapacity fromDictionary: limits)
			trusted: trusted held: held) first ].
	self assert: (select value: bytes value: target value: (self trustedOf: aCase) value: (self heldOf: aCase)) equals: 'exclude'.
	self assert: (select value: bytes value: target value: (self trustedOf: aCase) , (self trustedOf: aCase) value: (self heldOf: aCase)) equals: 'unknown'.
	self assert: (select value: bytes value: target value: (self trustedOf: aCase) value: (self heldOf: aCase) , (self heldOf: aCase)) equals: 'unknown'.
	self assert: (select value: bytes , #[32] value: target value: (self trustedOf: aCase) value: (self heldOf: aCase)) equals: 'unknown'.
	self assert: (select value: bytes value: { target first. target second. target third. target last + 1 } value: (self trustedOf: aCase) value: (self heldOf: aCase)) equals: 'unknown'.
	self should: [ select value: bytes value: #(0 #(1)) value: (self trustedOf: aCase) value: (self heldOf: aCase) ] raise: GtsV2EnvelopeError
]

{ #category : #tests }
GtsV2StringIndexTest >> testZeroBodyExclusionNamesThePlainRow [
	"P7 3.9b: plan 0 of the plain case is a valid exclusion. The decision is exclude, the selection names its signer, and the exhaustive scan of the target unit finds no occurrence."
	| aCase bytes limits evidence row target literal plan |
	aCase := self cases detect: [ :each | (each at: 'label') = 'plain' ].
	limits := (aCase at: 'capacities_read') first.
	bytes := self bytesOf: (aCase at: 'input_file').
	evidence := self readOf: aCase bytes: bytes capacity: limits.
	row := ((aCase at: 'result') at: 'plans') first.
	self assert: ((row at: 'plan') first) equals: 'exclude'.
	target := self targetOf: ((row at: 'plan') at: 2).
	literal := GtsHex decode: (row at: 'literal_hex').
	plan := evidence
		selectStringIndexInSegment: 0 target: target literal: literal probeLimit: (row at: 'probe_limit')
		bytes: bytes capacity: (GtsV2ReadCapacity fromDictionary: limits)
		trusted: (self trustedOf: aCase) held: (self heldOf: aCase).
	self assert: plan first equals: 'exclude'.
	self assert: (plan at: 4) first equals: 2.
	self assert: (self offsetsOf: literal in: (self unitIn: bytes target: target)) isEmpty
]
