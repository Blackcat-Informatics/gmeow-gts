"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2PayloadReferenceTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #accessing }
GtsV2PayloadReferenceTest >> defaultTimeLimit [
	^ 30 minutes
]

{ #category : #private }
GtsV2PayloadReferenceTest >> cases [
	"The shared cases of P1 3.1a, including the parity case, which verifies a referring frame, and the repair case, whose damaged reference the repair writes again."
	^ GtsV2ReadCorpus casesOf: GtsV2ReadCorpus root / 'P1' / 'payload-reference.json'
]

{ #category : #private }
GtsV2PayloadReferenceTest >> findingCodes [
	^ Dictionary new
		at: 'damaged_frame' put: 13; at: 'exceeds_capacity' put: 20;
		at: 'unknown_enumeration_value' put: 5; yourself
]

{ #category : #private }
GtsV2PayloadReferenceTest >> reasonCodes [
	^ Dictionary new
		at: 'reference_target' put: 103; at: 'payload_digest' put: 12; at: 'decoded_length' put: 13;
		at: 'total_decoded' put: 86; at: 'unknown_codec' put: 1; yourself
]

{ #category : #private }
GtsV2PayloadReferenceTest >> decodedOf: bytes registry: registry capacity: capacity at: offset [
	"The decoded payload of the frame item that starts at the zero-based offset, as the wire read keeps it."
	| decoded |
	(GtsV2Wire inspect: bytes budget: (capacity payloadBudget registryVersion: registry; yourself))
		eventsDo: [ :event | (event offset = offset and: [ event payload notNil ]) ifTrue: [ decoded := event payload decoded ] ]
		retainDecoded: true.
	^ decoded
]

{ #category : #private }
GtsV2PayloadReferenceTest >> failuresOfCase: aCase [
	| failures expected bytes registry |
	failures := OrderedCollection new.
	expected := aCase at: 'result'.
	registry := (aCase at: 'read') at: 'registry_version'.
	bytes := (GtsV2ReadCorpus root / 'P1' / (aCase at: 'input_file')) binaryReadStreamDo: [ :stream | stream upToEnd ].
	((aCase at: 'capacities_read' ifAbsent: [ { aCase at: 'capacity' } ]) select: [ :limits | (limits at: 'access') = 'whole' ])
		do: [ :limits |
			| capacity read result segment frame want findings |
			capacity := GtsV2ReadCapacity fromDictionary: limits.
			read := GtsV2ContentRead on: bytes.
			read capacity: capacity.
			read readers: 2 registryVersion: registry.
			read holdsReferenceEncoder: false.
			result := read result.
			segment := (result seventh at: 2) at: (expected at: 'segment' ifAbsent: [ 0 ]) + 1.
			frame := (segment at: 17) detect: [ :each | each first = (expected at: 'item' ifAbsent: [ 2 ]) ].
			want := expected at: 'payload'.
			(frame at: 6) = (want isString
				ifTrue: [ want = 'verified' ifTrue: [ #(1) ] ifFalse: [ #(2) ] ]
				ifFalse: [ { 3. want second = 'unknown_codec' ifTrue: [ 1 ] ifFalse: [ 2 ] } ])
				ifFalse: [ failures add: 'payload ', (frame at: 6) printString ].
			(expected includesKey: 'decoded_hex') ifTrue: [
				(GtsHex encode: (self decodedOf: bytes registry: registry capacity: capacity at: (frame at: 2)))
					= (expected at: 'decoded_hex') ifFalse: [ failures add: 'decoded bytes' ] ].
			(expected includesKey: 'fold') ifTrue: [
				(frame at: 9) = #(3 8) ifFalse: [ failures add: 'fold ', (frame at: 9) printString ] ].
			findings := (frame at: 11) collect: [ :finding | { finding first. finding second size = 2 ifTrue: [ finding second second ] } ].
			(expected includesKey: 'finding') ifTrue: [
				| names |
				names := expected at: 'finding'.
				(findings includes: { self findingCodes at: names first. self reasonCodes at: names second })
					ifFalse: [ failures add: 'findings ', findings printString ] ] ].
	^ failures
]

{ #category : #tests }
GtsV2PayloadReferenceTest >> testReferencesResolveWithinTheirSegmentOrDamageThePayload [
	"P1-40b and P1-40c: a reference takes the decoded bytes of an earlier direct frame of its own segment and charges its declared length; a missing, later, self, chained, foreign or mismatched target damages the payload with the recorded reason. The forward access is not implemented by this engine."
	| failures |
	failures := OrderedCollection new.
	self assert: self cases size equals: 14.
	self cases do: [ :aCase |
		(self failuresOfCase: aCase) do: [ :failure | failures add: (aCase at: 'label'), ': ', failure ] ].
	self assert: failures isEmpty description: failures printString
]

{ #category : #tests }
GtsV2PayloadReferenceTest >> testRepairCaseWritesTheVectorsRepairedCopyAndItsReferenceVerifies [
	"P5 7.2: the repair of the repair case hashes to the vector's repaired_sha256, and the reference reads verified in the repaired copy."
	| aCase bytes plan repaired read frame |
	aCase := self cases detect: [ :each | (each at: 'label') = 'repair' ].
	bytes := (GtsV2ReadCorpus root / 'P1' / (aCase at: 'input_file')) binaryReadStreamDo: [ :stream | stream upToEnd ].
	plan := GtsV2ParityRepair on: bytes.
	(GtsV2Wire inspect: bytes) eventsDo: [ :event | ] decodedWhen: [ :event | false ]
		unprotectedTailsDo: [ :offset :length | ] repairing: plan.
	plan finish.
	repaired := plan repairedBytes.
	self assert: repaired notNil description: 'a repaired copy'.
	self assert: (GtsHex encode: (GtsV2SealedHash sha256: repaired)) equals: ((aCase at: 'result') at: 'repaired_sha256').
	read := GtsV2ContentRead on: repaired.
	read capacity: (GtsV2ReadCapacity fromDictionary: (aCase at: 'capacity')).
	read readers: 2 registryVersion: ((aCase at: 'read') at: 'registry_version').
	read holdsReferenceEncoder: false.
	frame := ((read result seventh at: 2) first at: 17) detect: [ :each | each first = 2 ].
	self assert: (frame at: 6) equals: #(1)
]

{ #category : #tests }
GtsV2PayloadReferenceTest >> testReferenceTagBelowRegistry3IsForbiddenAndDamagesThePayload [
	"P1-40b and P2-57: the storage tag 3 in a segment whose opener declares registry 1, read by a reader of registry 3, is malformed_value with forbidden_combination and leaves the payload damaged."
	| bytes result frame |
	bytes := (GtsV2ReadCorpus root / 'P2' / 'registry__unknown__storage_kind.bin') binaryReadStreamDo: [ :stream | stream upToEnd ].
	result := (GtsV2ContentRead on: bytes) readers: 2 registryVersion: 3; result.
	frame := (((result seventh at: 2) first at: 17) detect: [ :each | each first = 1 ]).
	self assert: (frame at: 6) equals: #(2).
	self assert: ((frame at: 11) anySatisfy: [ :finding | finding first = 7 and: [ finding second = #(2 10) ] ])
]
