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
	(result frameType = 18 and: [ result payloadState ~~ nil and: [ result typedFindings isEmpty and: [ #(1 7) includes: result opaqueReason ] ] ])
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

{ #category : #private }
GtsV2SealedVectorTest >> nested: depth [
	"An array nested depth deep around 0: its innermost 0 stands at depth depth + 1 of its root."
	| item |
	item := 0.
	depth timesRepeat: [ item := Array with: item ].
	^ item
]

{ #category : #private }
GtsV2SealedVectorTest >> deepBindings [
	"A binding payload whose blank leaf, nested in triple leaves, holds the first item at depth 1025 and no
	failure of the records grammar before it."
	| term leaf |
	term := GtsCborWriter encode: #(1 0).
	leaf := GtsCborWriter encode: { 2. { ByteArray new: 32. 'b' asByteArray } }.
	511 timesRepeat: [ leaf := #[130 3 131], term, term, leaf ].
	^ #[129 130], leaf, (GtsCborWriter encode: { 2. ByteArray new: 32 })
]

{ #category : #private }
GtsV2SealedVectorTest >> frame: type content: content payload: payload after: predecessor on: output [
	"Writes one linked frame with storage stored_plain; answers its link."
	^ self frame: type content: content payload: payload storage: #(1) stored: payload after: predecessor on: output
]

{ #category : #private }
GtsV2SealedVectorTest >> frame: type content: content payload: payload storage: storage stored: stored after: predecessor on: output [
	"Writes one linked frame of the decoded payload with the storage and stored bytes; answers its link."
	| identity link |
	identity := ByteArray streamContents: [ :stream |
		GtsCborWriter write: type on: stream.
		GtsCborWriter write: (type < 14 or: [ type = 18 ]) on: stream.
		GtsCborWriter write: false on: stream.
		GtsCborWriter write: content on: stream.
		GtsCborWriter write: payload size on: stream.
		GtsCborWriter write: (GtsBlake3 deriveWith: 'gts2 payload' bytes: payload) on: stream ].
	link := GtsBlake3 deriveWith: 'gts2 frame'
		prefix: #[135 88 32], predecessor bytes: identity from: 1 to: identity size + 1.
	output nextPutAll: #[139 2]; nextPutAll: identity.
	GtsCborWriter write: storage on: output.
	GtsCborWriter write: stored on: output.
	GtsCborWriter write: link on: output.
	GtsCborWriter write: #() on: output.
	^ link
]

{ #category : #private }
GtsV2SealedVectorTest >> sealedSegmentKey [
	^ { ByteArray new: 32 withAll: 16rA1. ByteArray new: 32 withAll: 16rA2 }
]

{ #category : #private }
GtsV2SealedVectorTest >> sealedFileOfRegistry: registry inner: record [
	"A segment of the registry version with one keys frame, one sealed frame whose padded plaintext begins with the encoded inner record, and a commit. Answers { file. zero-based offset of the sealed frame. its length }."
	^ self sealedFileOfRegistry: registry before: #() inner: record
]

{ #category : #private }
GtsV2SealedVectorTest >> sealedFileOfRegistry: registry before: clearFrames inner: record [
	"As sealedFileOfRegistry:inner:, with the clear frames { type. content. payload } before the keys frame, which the sealed frame follows."
	| output header h0 context range link plain prk aead commit associated sv start length ordinal |
	output := ByteArray new writeStream.
	header := GtsCborWriter encode: { 1. 2. registry. 1. #(1). #(1). #(1) }.
	output nextPutAll: header.
	h0 := GtsBlake3 deriveWith: 'gts2 header' bytes: header.
	range := GtsV2Range new.
	range add: h0.
	context := 'depth' asByteArray.
	link := h0.
	clearFrames do: [ :spec |
		link := self frame: spec first content: spec second payload: spec third after: link on: output.
		range add: link ].
	ordinal := clearFrames size + 1.
	link := self frame: 17 content: #(1 0)
		payload: (GtsCborWriter encode: { { { self sealedSegmentKey first. 1. context } }. #() })
		after: link on: output.
	range add: link.
	plain := record, (ByteArray new: (GtsV2SealedTyped padme: record size) - record size).
	prk := GtsV2SealedHash hkdfExtractSalt: (ByteArray new: 32) input: self sealedSegmentKey second.
	aead := GtsV2SealedHash hkdfExpand: prk info: #[16r82 1 1] length: 32.
	commit := GtsV2SealedHash hkdfExpand: prk info: #[16r82 1 2] length: 32.
	associated := GtsCborWriter encode: { h0. self sealedSegmentKey first. context. 0. ordinal }.
	sv := GtsV2SealedHash hmacSha256Key: commit message: associated, plain.
	start := output position.
	link := self frame: 18 content: { 0. ordinal. sv }
		payload: (GtsV2AesGcmSiv encrypt: plain key: aead nonce: (sv first: 12) additionalData: associated)
		after: link on: output.
	length := output position - start.
	range add: link.
	self frame: 14 content: { range leafCount - 1. range root } payload: #[] after: link on: output.
	^ { output contents. start. length }
]

{ #category : #private }
GtsV2SealedVectorTest >> clearFindingsOfRegistry: registry type: type content: content payload: payload [
	"The findings of the one clear frame of a segment of the registry version, read at registry 3."
	^ (self clearFindingsOfRegistry: registry frames: { { type. content. payload. #(1). payload } }) first
]

{ #category : #private }
GtsV2SealedVectorTest >> clearFindingsOfRegistry: registry frames: specs [
	"The findings of each clear frame { type. content. decoded payload. storage. stored bytes } of a segment of the registry version that a commit closes, read at registry 3."
	| output header h0 range link result |
	output := ByteArray new writeStream.
	header := GtsCborWriter encode: { 1. 2. registry. 1. #(1). #(1). #(1) }.
	output nextPutAll: header.
	h0 := GtsBlake3 deriveWith: 'gts2 header' bytes: header.
	range := GtsV2Range new.
	range add: h0.
	link := h0.
	specs do: [ :spec |
		link := self frame: spec first content: spec second payload: spec third storage: spec fourth stored: spec fifth after: link on: output.
		range add: link ].
	self frame: 14 content: { range leafCount - 1. range root } payload: #[] after: link on: output.
	result := (GtsV2ContentRead on: output contents) readers: 1 registryVersion: 3; result.
	^ ((result seventh second first at: 17) first: specs size) collect: [ :frame | (frame at: 11) asArray ]
]

{ #category : #tests }
GtsV2SealedVectorTest >> testReferenceToAShallowTypedFailureIsJudgedOnItsDecodedPayload [
	"P1-40c and P1 6.3a: a target whose deep payload has a shallow typed failure is verified, so a stored_reference to it is judged on the target's decoded bytes with its own content record (a row_count of 0 is out_of_range), not as a damaged reference."
	| payload findings |
	payload := #[132 129 130 130 2], (ByteArray new: 1023 withAll: 129), #[0].
	findings := self clearFindingsOfRegistry: 3 frames: {
		{ 2. #(1 1). payload. #(1). payload }.
		{ 2. #(1 0). payload. #(3 0). #[] } }.
	self assert: (findings first collect: [ :finding | finding second ]) = #(#(2 4)) description: findings printString.
	self assert: (findings second collect: [ :finding | finding second ]) = #(#(2 6)) description: findings printString
]

{ #category : #private }
GtsV2SealedVectorTest >> deepRows [
	"A quads payload whose first run holds a chain with its innermost item at depth 1027, and no failure of the rows grammar before it."
	^ #[132 129 130 129 3], (ByteArray new: 1023 withAll: 129), #[0 128 128]
]

{ #category : #tests }
GtsV2SealedVectorTest >> testRowOrderOfANewerSegmentBeforeADepthRefusal [
	"P1 6.3a and P3 1.4 step 1: in a segment above the reader's registry, a row order above 2 is a later version's value, so the frame has unsupported_critical; order 0 is never a later version's value and gives malformed_value unregistered_value. Both stand before the depth refusal of the payload."
	| newer zero |
	newer := self clearFindingsOfRegistry: 4 type: 2 content: #(3 1) payload: self deepRows.
	self assert: (newer anySatisfy: [ :finding | finding first = 6 ]) description: newer printString.
	zero := self clearFindingsOfRegistry: 4 type: 2 content: #(0 1) payload: self deepRows.
	self deny: (zero anySatisfy: [ :finding | finding first = 6 ]) description: zero printString.
	self assert: (zero collect: [ :finding | finding second ]) first = #(2 7) description: zero printString
]

{ #category : #tests }
GtsV2SealedVectorTest >> testRowFrameAfterAStoppedFoldIsNotJudged [
	"P7 R11: unsupported_critical stops the fold, so a later row frame is stopped and is not judged by the content phase; the byte after the one item of its payload gives it no malformed_value. The same payload before any stop is wrong_length."
	| rows trailing stopped clear |
	rows := GtsCborWriter encode: #(#(#(#(1) 1)) #(#(2 1)) #(1) #(1)).
	trailing := rows, #[0].
	stopped := self clearFindingsOfRegistry: 4 frames: {
		{ 2. #(3 1). rows. #(1). rows }.
		{ 2. #(1 1). trailing. #(1). trailing } }.
	self assert: (stopped first anySatisfy: [ :finding | finding first = 6 ]) description: stopped printString.
	self assert: stopped second isEmpty description: stopped printString.
	clear := self clearFindingsOfRegistry: 4 type: 2 content: #(1 1) payload: trailing.
	self assert: (clear collect: [ :finding | finding second ]) = #(#(2 5)) description: clear printString
]

{ #category : #tests }
GtsV2SealedVectorTest >> testValueEntryGrammarStandsBeforeTrailingBytes [
	"P1 3.1, ORDER OF THE FIELD CHECKS: the grammar of the one item of a value payload (an entry digest that is not bytes, wrong_type) is judged before the byte after that item (wrong_length)."
	| payload findings |
	payload := (GtsCborWriter encode: #(#(0 4))), #[0].
	findings := self clearFindingsOfRegistry: 3 type: 11 content: { ByteArray new: 32. 4. 1 } payload: payload.
	self assert: (findings collect: [ :finding | finding second ]) = #(#(2 4)) description: findings printString
]

{ #category : #private }
GtsV2SealedVectorTest >> innerRecord: type content: content payload: payload [
	^ GtsCborWriter encode: { type. content. payload size. GtsBlake3 deriveWith: 'gts2 payload' bytes: payload. #(1). payload }
]

{ #category : #private }
GtsV2SealedVectorTest >> openSealed: built reader: reader [
	"The sealing layer over a built file for a reader of the registry version; answers { the sealed frame. the reader }."
	| sealing |
	sealing := GtsV2SealedReader
		read: built first
		segmentKeys: { self sealedSegmentKey }
		recipientKeys: #()
		work: GtsV2WorkBudget unlimited
		payloadBudget: (GtsV2PayloadBudget new registryVersion: reader; yourself)
		registry: reader.
	^ { sealing segments first detect: [ :each | each frameType = 18 ]. sealing }
]

{ #category : #private }
GtsV2SealedVectorTest >> assertDepthRefusal: opened of: built label: label [
	| frame observed |
	frame := opened first.
	observed := {
		frame typedFindings asArray.
		frame opaqueReason.
		frame payloadState.
		opened second unopenedSealedCount }.
	self
		assert: observed = { { { 20. #(2 100). #(1). #(2 2). { 2. built second }. { 2. built third }. #(2 1025) } }. 7. #(#unchecked 2). 1 }
		description: label, ' gives ', observed printString
]

{ #category : #tests }
GtsV2SealedVectorTest >> testSealedInnerRecordDeeperThanTheBoundIsRefusedForDepth [
	"P8 7.2 DEPTH: the inner record is a root of its own. The content of an inner type above the reader's registry, in a segment of a later version, is judged only for its heads, so its item at depth 1025 is refused for depth after the cipher and the commitment accept the frame."
	#(#(3 2) #(4 3)) do: [ :pair | | built |
		built := self sealedFileOfRegistry: pair first inner: (self innerRecord: 12 content: { self nested: 1100 } payload: #[]).
		self
			assertDepthRefusal: (self openSealed: built reader: pair second)
			of: built
			label: 'segment ', pair first printString, ' reader ', pair second printString ]
]

{ #category : #tests }
GtsV2SealedVectorTest >> testSealedInnerPayloadDeeperThanTheBoundIsRefusedForDepth [
	"P8 7.2 DEPTH: the decoded inner payload is a root of its own, in a segment of every registry version that seals, at every reader version. A payload whose deepest item stands at depth 1024 is not refused."
	| shallow term leaf |
	#(#(2 2) #(2 3) #(3 3)) do: [ :pair | | built opened |
		built := self sealedFileOfRegistry: pair first inner: (self innerRecord: 6 content: #(0) payload: self deepBindings).
		self
			assertDepthRefusal: (self openSealed: built reader: pair second)
			of: built
			label: 'segment ', pair first printString, ' reader ', pair second printString.
		term := GtsCborWriter encode: #(1 0).
		leaf := term.
		510 timesRepeat: [ leaf := #[130 3 131], term, term, leaf ].
		shallow := #[129 130], leaf, (GtsCborWriter encode: { 2. ByteArray new: 32 }).
		self assert: (GtsV2CborWalker positionOfFirstItemDeeperThan: 1023 in: shallow) notNil.
		self assert: (GtsV2CborWalker positionOfFirstItemDeeperThan: 1024 in: shallow) isNil.
		opened := self openSealed: (self sealedFileOfRegistry: pair first inner: (self innerRecord: 6 content: #(0) payload: shallow)) reader: pair second.
		self assert: opened first isResolved.
		self deny: (opened first typedFindings anySatisfy: [ :finding | finding first = 20 ]) ]
]

{ #category : #tests }
GtsV2SealedVectorTest >> testReferenceToARefusedTargetMakesNoRefusalOfItsOwn [
	"P1-40c and P1 6.3a: a stored_reference to a target refused for depth has the target's unchecked payload, so no rule of its content record is judged and it carries no depth finding of its own, even with a row order of a later version."
	| findings |
	findings := self clearFindingsOfRegistry: 4 frames: {
		{ 2. #(1 1). self deepRows. #(1). self deepRows }.
		{ 2. #(9 1). self deepRows. #(3 0). #[] } }.
	self assert: (findings first collect: [ :finding | finding first ]) = #(20) description: findings printString.
	self assert: findings second isEmpty description: findings printString
]

{ #category : #tests }
GtsV2SealedVectorTest >> testBindingRecordFailureStandsBeforeTrailingBytes [
	"P3 6.3 and P1 6.3a: the records of a binding payload are judged before the bytes after its one item, which are no items of its root: a record that is not an array is wrong_type although bytes follow the item."
	| findings |
	findings := self clearFindingsOfRegistry: 3 type: 6 content: #(2) payload: #[130 96 24 1], (ByteArray new: 1100 withAll: 129), #[0].
	self assert: (findings collect: [ :finding | finding second ]) = #(#(2 4)) description: findings printString
]

{ #category : #tests }
GtsV2SealedVectorTest >> testExecutableRevisionStandsBeforeADepthRefusal [
	"P12-9 and P1 6.3a: the revision of an executable is a value of its content record, judged before the payload. Revision 2 is out_of_range in a segment of registry 3 and makes a frame of unknown type in a segment of a later version, with or without an item at depth 1025 in the payload; revision 1 leaves the deep payload refused for depth."
	| deep reasons |
	deep := #[130], (ByteArray new: 1100 withAll: 129), #[0 0].
	reasons := [ :registry :revision :payload |
		(self clearFindingsOfRegistry: registry type: 24 content: { revision } payload: payload)
			collect: [ :finding | { finding first. finding second } ] ].
	self assert: (reasons value: 3 value: 2 value: deep) = #(#(7 #(2 6))) description: (reasons value: 3 value: 2 value: deep) printString.
	self assert: (reasons value: 3 value: 2 value: #[128]) = #(#(7 #(2 6))).
	self assert: (reasons value: 4 value: 2 value: deep) = #(#(5 #(2 2))) description: (reasons value: 4 value: 2 value: deep) printString.
	self assert: (reasons value: 4 value: 2 value: #[128]) = #(#(5 #(2 2))).
	self assert: (reasons value: 3 value: 1 value: deep) = #(#(20 #(2 100)))
]

{ #category : #tests }
GtsV2SealedVectorTest >> testNoSealedFrameIsOpenedAfterAClearFrameStopsTheFold [
	"P2-62 and P8-33: a clear quads frame of a row order that only a later registry version names stops the fold, and a sealed frame after it is not opened, so its deep inner quads payload is not refused for depth. After a clear frame of a registered order the same sealed frame is opened and refused."
	| rows opened |
	rows := #[132 129 130 129 1 1 129 130 2 1 129 1 129 1].
	opened := self openSealed: (self sealedFileOfRegistry: 4 before: { { 2. #(9 1). rows } } inner: (self innerRecord: 2 content: #(1 1) payload: self deepRows)) reader: 3.
	self assert: opened first opaqueReason equals: 5.
	self deny: (opened first typedFindings anySatisfy: [ :finding | finding first = 20 ]).
	opened := self openSealed: (self sealedFileOfRegistry: 4 before: { { 2. #(1 1). rows } } inner: (self innerRecord: 2 content: #(1 1) payload: self deepRows)) reader: 3.
	self assert: opened first opaqueReason equals: 7.
	self assert: (opened first typedFindings anySatisfy: [ :finding | finding first = 20 ])
]

{ #category : #tests }
GtsV2SealedVectorTest >> testSealedSnapshotIsJudgedAsAClearSnapshot [
	"P8 7.2 DEPTH and P10 4.1: a sealed snapshot payload [role, body] whose body nests to depth 1025 is refused for depth, as a clear snapshot frame is; a role that no version registers, read before the body, stands as malformed_value unregistered_value."
	| chain built frame |
	chain := (ByteArray new: 1023 withAll: 129), #[0].
	built := self sealedFileOfRegistry: 3 inner: (self innerRecord: 11 content: #() payload: #[130 1], chain).
	self assertDepthRefusal: (self openSealed: built reader: 3) of: built label: 'snapshot role 1'.
	frame := (self openSealed: (self sealedFileOfRegistry: 3 inner: (self innerRecord: 11 content: #() payload: #[130 9], chain)) reader: 3) first.
	self assert: (frame typedFindings collect: [ :finding | { finding first. finding second } ]) asArray equals: #(#(7 #(2 7))).
	self assert: frame opaqueReason equals: 2
]

{ #category : #tests }
GtsV2SealedVectorTest >> testShallowTypedFailureStandsBeforeASealedDepthRefusal [
	"P1 6.3a, shallow findings: a typed failure that the bytes before the refusal point decide stands, in the inner record (a content value that is not a uint) and in the decoded inner payload (a binding record that is not an array)."
	| cases |
	cases := {
		self innerRecord: 6 content: { self nested: 1100 } payload: #[].
		self innerRecord: 6 content: #(0) payload: #[130 0], self deepBindings allButFirst }.
	cases do: [ :record | | frame |
		frame := (self openSealed: (self sealedFileOfRegistry: 3 inner: record) reader: 3) first.
		self assert: (frame typedFindings collect: [ :finding | { finding first. finding second } ]) asArray equals: #(#(7 #(2 4))).
		self assert: frame opaqueReason equals: 2 ]
]
