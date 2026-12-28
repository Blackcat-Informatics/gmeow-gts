"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedVectorTest,
	#superclass : #TestCase,
	#instVars : [ 'lastWork' ],
	#category : #'Gts-Tests'
}

{ #category : #accessing }
GtsV2SealedVectorTest >> defaultTimeLimit [
	^ 60 minutes
]

{ #category : #private }
GtsV2SealedVectorTest >> vectorNamed: name [
	^ STONJSON fromString: ('/workspace/vectors/v2/P8/', name, '.json') asFileReference contents
]

{ #category : #private }
GtsV2SealedVectorTest >> hexBytes: aString [
	^ GtsHex decode: aString
]

{ #category : #private }
GtsV2SealedVectorTest >> segmentEntriesOf: sealingInput [
	^ ((sealingInput at: 'segment_keys' ifAbsent: [ #() ]) collect: [ :entry |
		entry isDictionary
			ifTrue: [ { self hexBytes: (entry at: 'key_id'). self hexBytes: (entry at: 'segment_key') } ]
			ifFalse: [ { self hexBytes: entry first. self hexBytes: entry second } ] ]) asArray
]

{ #category : #private }
GtsV2SealedVectorTest >> recipientEntriesOf: sealingInput [
	^ ((sealingInput at: 'recipient_keys' ifAbsent: [ #() ]) collect: [ :entry |
		entry isDictionary
			ifTrue: [ { entry at: 'suite'. self hexBytes: (entry at: 'recipient_key_id'). self hexBytes: (entry at: 'seed') } ]
			ifFalse: [ { entry first. self hexBytes: entry second. self hexBytes: entry third } ] ]) asArray
]

{ #category : #private }
GtsV2SealedVectorTest >> corpusDirectories [
	"The corpus directory of P8 and the directory into which the release archive of the inputs that the corpus does not store is expanded (vectors/v2/ABSENT.md)."
	^ #('/workspace/vectors/v2/P8' '/workspace/vectors/v2/P7' '/workspace/.stage/absent/x/vectors/v2/P8')
]

{ #category : #private }
GtsV2SealedVectorTest >> fileNamed: name [
	"The stored file, or the zstd file of the corpus that expands to it, or nil."
	self corpusDirectories do: [ :directory |
		(directory, '/', name) asFileReference exists ifTrue: [ ^ (directory, '/', name) asFileReference ].
		(directory, '/', name, '.zst') asFileReference exists ifTrue: [ ^ (directory, '/', name, '.zst') asFileReference ] ].
	^ nil
]

{ #category : #private }
GtsV2SealedVectorTest >> hasInput: name [
	^ (self fileNamed: name) notNil
]

{ #category : #private }
GtsV2SealedVectorTest >> inputNamed: name [
	"The expanded bytes of a corpus file."
	| file bytes |
	file := self fileNamed: name.
	bytes := file binaryReadStreamDo: [ :stream | stream upToEnd ].
	^ file extension = 'zst' ifTrue: [ GtsZstd decompress: bytes ] ifFalse: [ bytes ]
]

{ #category : #private }
GtsV2SealedVectorTest >> expectedOf: case [
	"The recorded read_result of a case, decoded; nil when it has none."
	(case includesKey: 'read_result') ifTrue: [ ^ GtsCborReader decode: (GtsHex decode: (case at: 'read_result')) ].
	(case includesKey: 'read_result_file') ifTrue: [ ^ GtsCborReader decode: (self inputNamed: (case at: 'read_result_file')) ].
	^ nil
]

{ #category : #private }
GtsV2SealedVectorTest >> readCase: case [
	"Runs the sealing layer on the input of a case; answers the reader, or the signalled stop or refusal."
	| capacity read sealingInput bytes budget work payload registry |
	capacity := case at: 'capacity'.
	read := case at: 'read' ifAbsent: [ nil ].
	read ifNil: [ read := Dictionary new ].
	sealingInput := (read at: 'sealing_input' ifAbsent: [ nil ]) ifNil: [ Dictionary new ].
	registry := (read ifNil: [ Dictionary new ]) at: 'registry_version' ifAbsent: [
		(sealingInput notEmpty or: [ (case includesKey: 'read_result') not ])
			ifTrue: [ 2 ]
			ifFalse: [ (GtsCborReader decode: (GtsHex decode: (case at: 'read_result'))) at: 2 ] ].
	bytes := self inputNamed: (case at: 'input_file').
	work := GtsV2WorkBudget
		labelling: (capacity at: 'labelling_units')
		cryptographic: (capacity at: 'cryptographic_units').
	work recordLedger.
	lastWork := work.
	payload := ((GtsV2PayloadBudget withReadLimit: (capacity at: 'decoded_bytes_per_read'))
		storedLimit: (capacity at: 'stored_bytes_per_frame') frameLimit: (capacity at: 'decoded_bytes_per_frame'))
		itemLimit: (capacity at: 'items_per_read');
		rebuiltLimit: (capacity at: 'rebuilt_bytes_per_read');
		formedLimit: (capacity at: 'formed_bytes_per_read');
		yourself.
	^ [ self chargeHeldKeysOf: read on: work.
		GtsV2SealedReader
		read: bytes
		segmentKeys: (self segmentEntriesOf: sealingInput)
		recipientKeys: (self recipientEntriesOf: sealingInput)
		work: work
		payloadBudget: payload
		registry: registry
		forward: false ]
		on: GtsV2BudgetExhausted, GtsV2ReadCancelled, GtsV2SealedInputRefused
		do: [ :stop | stop ]
]

{ #category : #private }
GtsV2SealedVectorTest >> chargeHeldKeysOf: read on: work [
	"Prepare the P6 inputs using the same ordering, charges and key derivation as a wire read."
	GtsV2WireFindings on: #[] budget: nil
		held: ((read at: 'held_keys' ifAbsent: [ #() ]) collect: [ :entry |
			GtsV2ReadCorpus decodeHeldKey: entry ])
		trusted: ((read at: 'trusted_keys' ifAbsent: [ #() ]) collect: [ :entry | GtsHex decode: entry ])
		work: work
]

{ #category : #private }
GtsV2SealedVectorTest >> expectedFilterCodes [
	^ #(5 7 13 18 20 49 50 51 52)
]

{ #category : #private }
GtsV2SealedVectorTest >> compareCase: case reader: reader label: label [
	"Compares, for each keys and sealed frame of each segment, the findings of P8 3.4 and the malformed, damaged and exceeds_capacity findings of the opening, the payload state, the opaque reason and the unopened count with the recorded read_result. Answers the list of differences."
	| expected segments problems unopened visible |
	problems := OrderedCollection new.
	expected := self expectedOf: case.
	segments := (expected at: 7) at: 2.
	segments size = reader segments size
		ifFalse: [ problems add: label, ' segments ', segments size printString, ' vs ', reader segments size printString ].
	segments doWithIndex: [ :segment :segmentIndex | | mine |
		mine := segmentIndex <= reader segments size ifTrue: [ reader segments at: segmentIndex ] ifFalse: [ #() ].
		mine isEmpty ifFalse: [ (segment at: 17) do: [ :frame | | position type |
			position := frame at: 1.
			type := (frame at: 4) size = 2 ifTrue: [ (frame at: 4) at: 2 ].
			(type notNil and: [ type = 17 or: [ type = 18 ] ]) ifTrue: [
				| result |
				result := mine detect: [ :each | each position = position ] ifNone: [ nil ].
				result
					ifNil: [ problems add: label, ' seg ', segmentIndex printString, ' frame ', position printString, ' not produced' ]
					ifNotNil: [ self compareFrame: frame with: result label: label, ' seg ', segmentIndex printString, ' frame ', position printString into: problems ] ] ] ] ].
	visible := (expected at: 7) at: 5.
	unopened := visible first = 2 ifTrue: [ visible at: 3 ] ifFalse: [ 0 ].
	unopened = reader unopenedSealedCount
		ifFalse: [ problems add: label, ' unopened_sealed ', unopened printString, ' vs ', reader unopenedSealedCount printString ].
	^ problems
]

{ #category : #private }
GtsV2SealedVectorTest >> compareFrame: expected with: result label: label into: problems [
	| findings foldState payloadState mineFindings reason typedPayload |
	findings := (expected at: 11) reject: [ :finding | finding first = 17 ].
	foldState := expected at: 9.
	payloadState := expected at: 6.
	mineFindings := result typedFindings.
	(result opaqueReason isNil and: [ result isResolved not and: [ result isApplied not ] ]) ifTrue: [ ^ self ].
	"Step 1 of 7.2 belongs to the container: the findings of a damaged or refused payload are its own."
	(result frameType = 18 and: [ result payloadState ~~ nil and: [ result findings isEmpty and: [ #(1 7) includes: result opaqueReason ] ] ])
		ifTrue: [ findings := #() ].
	result isResolved ifTrue: [
		(expected at: 10) asArray = result rebuilds asArray
			ifFalse: [ problems add: label, ' rebuilds expected ', (expected at: 10) printString, ' got ', result rebuilds printString ] ].
	findings asArray = mineFindings asArray
		ifFalse: [ problems add: label, ' findings expected ', findings printString, ' got ', mineFindings printString ].
	reason := result opaqueReason.
	(result isFolded or: [ result isApplied ])
		ifTrue: [ foldState first = 1 ifFalse: [ problems add: label, ' fold expected ', foldState printString, ' got folded' ] ]
		ifFalse: [
			(foldState first = 3 and: [ foldState second = reason ])
				ifFalse: [ problems add: label, ' fold expected ', foldState printString, ' got opaque ', reason printString ] ].
	typedPayload := result payloadState
		ifNil: [ #(1) ]
		ifNotNil: [ :state | state == #damaged ifTrue: [ #(2) ] ifFalse: [ { 3. state second = 'unknown_codec' ifTrue: [ 1 ] ifFalse: [ 2 ] } ] ].
	result payloadState isArray ifTrue: [ typedPayload := { 3. result payloadState second isInteger ifTrue: [ result payloadState second ] ifFalse: [ 2 ] } ].
	typedPayload = payloadState
		ifFalse: [ problems add: label, ' payload expected ', payloadState printString, ' got ', typedPayload printString ]
]

{ #category : #private }
GtsV2SealedVectorTest >> runVectorNamed: name [
	"Runs every case of a vector file that stores its input; answers the list of differences."
	| document problems |
	document := self vectorNamed: name.
	problems := OrderedCollection new.
	(document at: 'cases') do: [ :case | | label outcome refusal |
		label := name, ':', (case at: 'label' ifAbsent: [ '' ]).
		(case includesKey: 'input_file')
			ifFalse: [ problems add: label, ' SKIPPED no input file: a known-answer or writer case, covered by GtsV2SealedPrimitivesTest' ]
			ifTrue: [
				(self hasInput: (case at: 'input_file'))
					ifFalse: [ problems add: label, ' SKIPPED input file absent' ]
					ifTrue: [
						outcome := self readCase: case.
						refusal := (case at: 'result' ifAbsent: [ Dictionary new ]) at: 'sealing_input_refused' ifAbsent: [ nil ].
						refusal ifNotNil: [
							((outcome isKindOf: GtsV2SealedInputRefused) and: [
								outcome reason = (refusal at: 'reason') and: [ outcome index = (refusal at: 'index') ] ])
								ifFalse: [ problems add: label, ' expected sealing input refusal ', refusal printString ] ]
						ifNil: [ (case includesKey: 'read_stopped')
							ifTrue: [
								(outcome isKindOf: GtsV2BudgetExhausted) | (outcome isKindOf: GtsV2ReadCancelled)
									ifTrue: [
										(GtsHex encode: outcome encoding) = (case at: 'read_stopped')
											ifFalse: [ problems add: label, ' stop expected ', (case at: 'read_stopped'), ' got ', (GtsHex encode: outcome encoding) ] ]
									ifFalse: [ problems add: label, ' expected a stop' ] ]
							ifFalse: [
								(outcome isKindOf: Exception)
									ifTrue: [ problems add: label, ' signalled ', outcome messageText printString ]
									ifFalse: [
										((case includesKey: 'read_result') or: [ case includesKey: 'read_result_file' ])
											ifTrue: [ problems addAll: (self compareCase: case reader: outcome label: label) ] ] ] ] ] ] ].
	^ problems
]

{ #category : #tests }
GtsV2SealedVectorTest >> testAllRecordedVectors [
	| names problems fatal report |
	names := ('/workspace/vectors/v2/P8' asFileReference files select: [ :file | file extension = 'json' ])
		collect: [ :file | file basenameWithoutExtension ].
	names := names asSortedCollection asArray.
	problems := OrderedCollection new.
	names do: [ :name |
		problems addAll: ([ self runVectorNamed: name ] on: Error do: [ :error |
			{ name, ' ERROR ', error class name, ': ', error messageText printString } ]) ].
	report := String streamContents: [ :stream | problems do: [ :line | stream nextPutAll: line; cr ] ].
	problems do: [ :line | ('VECTOR ', line) crTrace ].
	fatal := problems reject: [ :line | line includesSubstring: 'SKIPPED' ].
	self assert: fatal isEmpty description: fatal size printString, ' differences, first: ', (fatal isEmpty ifTrue: [ '' ] ifFalse: [ fatal first ])
]

{ #category : #tests }
GtsV2SealedVectorTest >> testWholeReadSharesTheDecodedAllowanceAcrossSealedSegments [
	"The two wire segments spend 2802 decoded bytes before their 44-byte inner payloads."
	| document example prefix bytes |
	document := STONJSON fromString: '/workspace/vectors/v2/P7/read__budget__sealed-example.json' asFileReference contents.
	example := (document at: 'cases') last.
	prefix := (self inputNamed: (example at: 'input_file')) first: 1614.
	bytes := prefix, prefix.
	#((2845 ((3 7) (3 7))) (2846 ((1) (3 7))) (2889 ((1) (3 7))) (2890 ((1) (1)))) do: [ :row |
		| capacity reader segments |
		capacity := (example at: 'capacity') copy.
		capacity at: 'decoded_bytes_per_read' put: row first.
		reader := GtsV2ContentRead on: bytes.
		reader readers: 1 registryVersion: 2.
		reader capacity: (GtsV2ReadCapacity fromDictionary: capacity).
		GtsV2ReadCorpus sealingOf: (example at: 'read') into: reader.
		segments := reader result seventh second.
		self assert: segments size equals: row second size.
		segments with: row second do: [ :segment :expected |
			| frame |
			frame := (segment at: 17) last.
			self assert: (frame at: 9) equals: expected.
			expected first = 3 ifTrue: [
				self assert: ((frame at: 11) anySatisfy: [ :finding |
					finding first = 20 and: [ finding second = #(2 86) ] ]) ] ] ]
]

{ #category : #tests }
GtsV2SealedVectorTest >> testSealedWorkedExampleOfTheCryptographicBudget [
	"The sealing layer spends 704 units through stage 2. The composite checks account for the remaining 136 of the example's 840 units."
	| document |
	document := STONJSON fromString: '/workspace/vectors/v2/P7/read__budget__sealed-example.json' asFileReference contents.
	(document at: 'cases') do: [ :case | | outcome stopped label expectedSpent |
		label := case at: 'label'.
		outcome := self readCase: case.
		stopped := case at: 'read_stopped' ifAbsent: [ nil ].
		(stopped isNil or: [ (stopped last: 2) = '05' ])
			ifTrue: [
				expectedSpent := 704.
				self assert: (outcome isKindOf: GtsV2SealedReader) description: label, ' completes the sealing layer'.
				self assert: (lastWork spentOf: GtsV2WorkBudget cryptographicResource) equals: expectedSpent.
				stopped isNil ifTrue: [
					| problems |
					problems := self compareCase: case reader: outcome label: label.
					self assert: problems isEmpty description: problems printString ] ]
			ifFalse: [
				self assert: (outcome isKindOf: GtsV2BudgetExhausted) description: label, ' stops'.
				self assert: (GtsHex encode: outcome encoding) equals: stopped ] ]
]

{ #category : #tests }
GtsV2SealedVectorTest >> testUnsupportedInnerStopsFurtherOpeningDebits [
	"Under P8-33 only the first unknown inner type is opened before the fold stops."
	| document case reader |
	document := STONJSON fromString: '/workspace/vectors/v2/P7/read__sealed-snapshot.json' asFileReference contents.
	case := (document at: 'cases') detect: [ :each | (each at: 'label') = 'registry-2-key-R' ].
	reader := self readCase: case.
	self assert: (reader isKindOf: GtsV2SealedReader).
	self assert: (lastWork ledger count: [ :debit | debit third = 'sealed_opening' ]) equals: 1
]

{ #category : #tests }
GtsV2SealedVectorTest >> testAnInnerSuppressFrameIsAuthenticatedByItsSealedFrame [
	"P7 1.3, VISIBILITY: a folded suppress frame that a sealed frame opened to counts as unauthenticated unless the sealed frame is an authenticated frame."
	| case read bytes |
	case := ((self vectorNamed: 'p8-audiences-suppress') at: 'cases') detect: [ :each | (each at: 'label') = 'every-key' ].
	read := case at: 'read'.
	bytes := self inputNamed: (case at: 'input_file').
	{ (read at: 'trusted_keys') -> #(1 0). #() -> #(1 1) } do: [ :row |
		| reader |
		reader := GtsV2ContentRead on: bytes.
		reader readers: 1 registryVersion: 3.
		reader capacity: (GtsV2ReadCapacity fromDictionary: (case at: 'capacity')).
		reader
			trusted: (row key collect: [ :entry | GtsHex decode: entry ])
			held: ((read at: 'held_keys') collect: [ :entry | GtsV2ReadCorpus decodeHeldKey: entry ]).
		GtsV2ReadCorpus sealingOf: read into: reader.
		self assert: (reader result seventh at: 5) equals: row value ]
]

{ #category : #tests }
GtsV2SealedVectorTest >> testAnOpenedTermsFrameReservesItsIdsForTheClearFramesAfterIt [
	"P3 2.1 and P8 6.7: the expected base of a clear terms frame counts the terms frames that sealed frames before it opened to, and no unopened one."
	((self vectorNamed: 'p8-private-dictionary') at: 'cases') do: [ :case |
		| reader frames |
		reader := GtsV2ContentRead on: (self inputNamed: (case at: 'input_file')).
		reader readers: 1 registryVersion: 3.
		reader capacity: (GtsV2ReadCapacity fromDictionary: (case at: 'capacity')).
		GtsV2ReadCorpus sealingOf: (case at: 'read') into: reader.
		frames := [ :result | ((result seventh at: 2) first at: 17) collect: [ :frame | { frame at: 9. frame at: 11 } ] ].
		self
			assert: (GtsHex encode: (GtsCborWriter encode: (frames value: reader result) asArray))
			equals: (GtsHex encode: (GtsCborWriter encode: (frames value: (self expectedOf: case)) asArray)) ]
]

{ #category : #tests }
GtsV2SealedVectorTest >> testACompressedSnapshotIsRefusedOnlyByAReaderThatHoldsTheType [
	"P8-66 at step 8 of P8 7.2, in a segment of version 3."
	| plain |
	plain := GtsHex decode: '860b80035820' , (String new: 64 withAll: $0) , '82020143820180'.
	{ 2 -> nil. 3 -> 'forbidden_combination' } do: [ :row |
		| record |
		record := GtsV2SealedInnerRecord new parse: plain registry: 3 reader: row key refusedAt: nil.
		self assert: (record envelopeProblemFor: row key) equals: row value ]
]

{ #category : #tests }
GtsV2SealedVectorTest >> testAnUnknownInnerCodecIsTheSubjectOfItsFinding [
	"P2-46: the finding names the code and the position, and has no offset and no length."
	self
		assert: (GtsV2SealedFinding unknownCodec: 4 position: 2) asTyped
		equals: #( 5 #(2 1) #(2 #(1 4)) #(2 2) #(1) #(1) #(1) )
]

{ #category : #private }
GtsV2SealedVectorTest >> viewOf: frame position: position [
	"The frame of a logical trace as the judge of the member indexes sees it. Every member of a counted pack is given one unit digest, since the layout reads only the number of members."
	| view inner index |
	view := GtsV2SealedView
		position: position
		ordinal: (frame at: 'o')
		transparent: (frame at: 'transparent' ifAbsent: [ false ]).
	(frame at: 'outer') = 'sealed' ifFalse: [ ^ view ].
	inner := frame at: 'inner'.
	view markSealedUnder: (frame at: 'key').
	(#( 'unresolved' 'unattributed' ) includes: inner) ifTrue: [ ^ view ].
	view markResolved.
	inner = 'pack' ifTrue: [
		| units |
		(frame at: 'counted') ifTrue: [
			units := Dictionary new: (frame at: 'members').
			1 to: (frame at: 'members') do: [ :member | units at: member put: #[] ] ].
		view markPackUnits: units ].
	inner = 'sealed_members' ifTrue: [
		index := ((frame at: 'count_ok') and: [ frame at: 'order_ok' ]) ifTrue: [
			GtsV2SealedMemberIndex
				position: position
				ordinal: (frame at: 'o')
				keyIndex: (frame at: 'key')
				first: (frame at: 'first')
				entries: #() ].
		view markMemberFrame: index ].
	^ view
]

{ #category : #private }
GtsV2SealedVectorTest >> refusedOrdinalsOf: frames [
	"The ordinals of the member indexes whose layout the judge refuses, over the segments of a trace."
	| segments refused |
	segments := OrderedCollection with: OrderedCollection new.
	frames do: [ :frame |
		(frame includesKey: 'opener')
			ifTrue: [ segments add: OrderedCollection new ]
			ifFalse: [ segments last add: (self viewOf: frame position: segments last size + 1) ] ].
	refused := OrderedCollection new.
	segments do: [ :views |
		(GtsV2SealedMemberJudge judge: views) broken keys asSortedCollection do: [ :position |
			refused add: (views at: position) ordinal ] ].
	^ refused asArray
]

{ #category : #tests }
GtsV2SealedVectorTest >> testTheLayoutOfAMemberIndexFollowsEachLogicalTrace [
	"P8-62: the candidate is the later of the last unresolved frame of the key and the last unattributed frame, and either alone makes one. A frame with no ordinal is as a neighbour none of the three kinds that an index can follow."
	| traces |
	traces := (STONJSON fromString:
		'/workspace/vectors/v2/proposals/sealed-member-partial-reads/cases.json' asFileReference contents) at: 'cases'.
	self assert: traces size equals: 31.
	traces do: [ :trace |
		self
			assert: (self refusedOrdinalsOf: (trace at: 'frames'))
			equals: ((((trace at: 'expect') at: 'findings')
				select: [ :finding | (finding at: 'reason') = 'unordered_or_repeated' ])
				collect: [ :finding | finding at: 'ordinal' ]) asArray ].
	#( 1 nil ) do: [ :ordinal |
		| frames |
		frames := {
			Dictionary new at: 'outer' put: 'sealed'; at: 'key' put: 0; at: 'inner' put: 'unresolved'; at: 'o' put: ordinal; yourself.
			Dictionary new at: 'outer' put: 'sealed'; at: 'key' put: 0; at: 'inner' put: 'sealed_members'; at: 'first' put: 0;
				at: 'count_ok' put: true; at: 'order_ok' put: true; at: 'o' put: 2; yourself }.
		self assert: (self refusedOrdinalsOf: frames) equals: (ordinal ifNil: [ #( 2 ) ] ifNotNil: [ #() ]) ]
]
