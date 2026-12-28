"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #accessing }
GtsV2CanonicalTest >> defaultTimeLimit [
	^ 60 minutes
]

{ #category : #private }
GtsV2CanonicalTest >> corpusFiles [
	"The entry files of the generation 2 corpus, in name order."
	^ (('/workspace/vectors/v2' asFileReference directories
		select: [ :directory | directory basename beginsWith: 'P' ])
		inject: OrderedCollection new
		into: [ :all :directory |
			all addAll: (directory files select: [ :file | file extension = 'json' ]).
			all ]) asSortedCollection: [ :a :b | a fullName <= b fullName ]
]

{ #category : #private }
GtsV2CanonicalTest >> recordedCanonicalOf: entry [
	"The canonical_result records of the claimed segments of the recorded read_result of a case, in segment order."
	| recorded file |
	recorded := GtsCborReader decode: (GtsHex decode: (entry at: 'read_result')).
	file := recorded seventh.
	(file isArray and: [ file first = 2 ]) ifFalse: [ ^ #() ].
	^ (file second collect: [ :segment | segment at: 15 ]) select: [ :canonical | canonical first == true ]
]

{ #category : #private }
GtsV2CanonicalTest >> holdsEncoderFor: entry recorded: recorded [
	"The case's own declaration; a case that declares none and records encoder_not_held is read by a reader without the reference encoder (P7 4.4)."
	| read |
	read := entry at: 'read' ifAbsent: [ Dictionary new ].
	(read at: 'holds_reference_encoder' ifAbsent: [ true ]) ifFalse: [ ^ false ].
	^ (recorded anySatisfy: [ :canonical | canonical fourth = #(2 4) ]) not
]

{ #category : #private }
GtsV2CanonicalTest >> canonicalOf: bytes capacity: capacity holdsEncoder: holds [
	"The canonical_result record of every segment that claims the canonical form, through the production entry point GtsV2CanonicalFeed."
	| work report source feed budget |
	work := capacity workBudget.
	budget := capacity payloadBudget registryVersion: 3; yourself.
	report := (GtsV2Wire inspect: bytes budget: budget)
		readerGenerations: 1;
		typedWireFindingsHeld: #() trusted: #() work: work beforeEvents: [ :found |
			found readerRegistry: 3.
			found sealedReader: (GtsV2SealedReader read: bytes segmentKeys: #() recipientKeys: #() work: work payloadBudget: budget copy registry: 3 forward: false) ].
	source := GtsV2LabellingSource on: report work: work capacity: capacity.
	feed := GtsV2CanonicalFeed report: report bytes: bytes holdsEncoder: holds capacity: capacity.
	^ ((0 to: report segmentCount - 1) select: [ :ordinal | report segmentFact: #claimsCanonical at: ordinal ])
		collect: [ :ordinal | (feed decorate: (source outcomeOfSegment: ordinal) ordinal: ordinal) canonical ]
]

{ #category : #private }
GtsV2CanonicalTest >> runCorpus [
	"Answer { cases run. cases skipped for an absent input or injected read failure. failures as strings }."
	| run skipped failures |
	run := 0.
	skipped := 0.
	failures := OrderedCollection new.
	self corpusFiles do: [ :file |
		| cases |
		cases := [ (STONJSON fromString: file contents) at: 'cases' ifAbsent: [ #() ] ] on: Error do: [ :error | #() ].
		cases isArray ifFalse: [ cases := #() ].
		cases do: [ :entry |
			| recorded name path read |
			recorded := (entry includesKey: 'read_result') ifTrue: [ [ self recordedCanonicalOf: entry ] on: Error do: [ :error | #() ] ] ifFalse: [ #() ].
			recorded isEmpty ifFalse: [
				name := file basename, ':', (entry at: 'label' ifAbsent: [ '' ]).
				path := (entry includesKey: 'input_file') ifTrue: [ file parent / (entry at: 'input_file') ].
				read := entry at: 'read' ifAbsent: [ Dictionary new ].
				(path notNil and: [ path isFile and: [ (read includesKey: 'read_failure') not ] ])
					ifFalse: [ skipped := skipped + 1 ]
					ifTrue: [
						| got |
						run := run + 1.
						got := [ self
							canonicalOf: (path binaryReadStreamDo: [ :stream | stream upToEnd ])
							capacity: (GtsV2ReadCapacity fromDictionary: (entry at: 'capacity'))
							holdsEncoder: (self holdsEncoderFor: entry recorded: recorded) ]
							on: Error do: [ :error | 'error: ', error messageText printString ].
						(got isString not and: [ (GtsCborWriter encode: got asArray) = (GtsCborWriter encode: recorded asArray) ])
							ifFalse: [ failures add: name, ' got ', got printString, ' want ', recorded printString ] ] ] ] ].
	^ { run. skipped. failures }
]

{ #category : #tests }
GtsV2CanonicalTest >> testEveryClaimedSegmentOfTheCorpusHasItsRecordedCanonicalResult [
	"P7 4.6: the canonical_result of each claimed segment, structure, labelling and storage level and first difference, equals the recorded one."
	| started outcome |
	started := Time millisecondClockValue.
	outcome := self runCorpus.
	('canonical corpus: ', outcome first printString, ' cases, ', outcome second printString, ' skipped for an absent input or injected read failure, ',
		(Time millisecondClockValue - started // 1000) printString, ' seconds') crTrace.
	outcome third do: [ :failure | failure crTrace ].
	self assert: outcome first > 150 description: 'the canonical corpus ran ', outcome first printString, ' cases'.
	self assert: outcome third isEmpty description: outcome third size printString, ' cases differ: ', (outcome third ifEmpty: [ '' ] ifNotEmpty: [ :all | all first ])
]
