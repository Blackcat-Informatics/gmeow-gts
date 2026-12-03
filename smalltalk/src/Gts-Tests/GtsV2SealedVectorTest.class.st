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
		registry: registry ]
		on: GtsV2BudgetExhausted, GtsV2ReadCancelled, GtsV2SealedInputRefused
		do: [ :stop | stop ]
]

{ #category : #private }
GtsV2SealedVectorTest >> chargeHeldKeysOf: read on: work [
	"The tag-9 schedule of the held verification keys (P6) that comes before the sealing input: one scan and one identifier each."
	| held |
	held := read at: 'held_keys' ifAbsent: [ #() ].
	held ifEmpty: [ ^ self ].
	held do: [ :entry |
		work debit: 1 stage: 9 item: 'key_scan' units: 1 + (GtsV2WorkBudget blocks: 1 + 1 + 34 + 2 + 34) ].
	work debit: 1 stage: 9 item: 'key_order' units: (GtsV2WorkBudget rounds: held size) * (held size * 10).
	held do: [ :entry |
		work debit: 1 stage: 9 item: 'held_key_identifier' units: 8 + (GtsV2WorkBudget blocks: 32) ]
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
	(document at: 'cases') do: [ :case | | label outcome |
		label := name, ':', (case at: 'label' ifAbsent: [ '' ]).
		(case includesKey: 'input_file')
			ifFalse: [ problems add: label, ' SKIPPED no input file: a known-answer or writer case, covered by GtsV2SealedPrimitivesTest' ]
			ifTrue: [
				(self hasInput: (case at: 'input_file'))
					ifFalse: [ problems add: label, ' SKIPPED input file absent' ]
					ifTrue: [
						outcome := self readCase: case.
						(case includesKey: 'read_stopped')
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
											ifTrue: [ problems addAll: (self compareCase: case reader: outcome label: label) ] ] ] ] ] ].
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
GtsV2SealedVectorTest >> testSealedWorkedExampleOfTheCryptographicBudget [
	"The worked example of P7 2.2: the stop of each credit that falls in the sealing layer (stage 9, 1 or 2). At credit 199 the layer completes with the 160 units it spends (22 for the held key, 10 for the scan of the recipient keys, 68 for the derivation, 38 for tag 1, 22 for tag 2) and the stop at stage 5 belongs to the signature layer after it. At credit 200 the recorded keys and sealed frames, including the index_claim_failed of a sealed pack with no member index (P8-45), equal the layer's."
	| document |
	document := STONJSON fromString: '/workspace/vectors/v2/P7/read__budget__sealed-example.json' asFileReference contents.
	(document at: 'cases') do: [ :case | | outcome stopped label expectedSpent |
		label := case at: 'label'.
		outcome := self readCase: case.
		stopped := case at: 'read_stopped' ifAbsent: [ nil ].
		(stopped isNil or: [ (stopped last: 2) = '05' ])
			ifTrue: [
				expectedSpent := 160.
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
