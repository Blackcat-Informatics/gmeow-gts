"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #accessing }
GtsV2LabellingTest >> defaultTimeLimit [
	^ 5 minutes
]

{ #category : #tests }
GtsV2LabellingTest >> testPositionedLineOrderIgnoresOctetPieceBoundaries [
	"L1 sorts the complete encoded line, including a first difference beyond a shared prefix."
	| split |
	split := { #[1]. #[2 3] }.
	self assert: (GtsV2LabellingBytes compare: split with: { #[1 2]. #[3] }) equals: 0.
	self assert: (GtsV2LabellingBytes compare: split with: { #[1 2]. #[4] }) equals: -1.
	self assert: (GtsV2LabellingBytes compare: split with: { #[1 2] }) equals: 1
]

{ #category : #private }
GtsV2LabellingTest >> casesOf: directory named: name [
	^ ((STONJSON fromString: ('/workspace/vectors/v2/', directory, '/', name, '.json') asFileReference contents) at: 'cases')
]

{ #category : #private }
GtsV2LabellingTest >> bytesOf: entry in: directory [
	^ ('/workspace/vectors/v2/', directory, '/', (entry at: 'input_file')) asFileReference
		binaryReadStreamDo: [ :stream | stream upToEnd ]
]

{ #category : #private }
GtsV2LabellingTest >> readCase: entry in: directory [
	"Run the case through the labelling read: { stop encoding in hex or '', the work budget, the source or nil }."
	| capacity budget source stop |
	capacity := GtsV2ReadCapacity fromDictionary: (entry at: 'capacity').
	budget := capacity workBudget.
	budget recordLedger.
	stop := ''.
	source := [ GtsV2LabellingSource read: (self bytesOf: entry in: directory) capacity: capacity work: budget ]
		on: GtsV2BudgetExhausted, GtsV2ReadCancelled
		do: [ :signal | stop := GtsHex encode: signal encoding asByteArray. nil ].
	^ { stop. budget. source }
]

{ #category : #private }
GtsV2LabellingTest >> assertCase: entry in: directory named: name total: total [
	"A stopped case stops as recorded; a completing case completes, debits the recorded total and has the recorded content digests."
	| label outcome recorded |
	label := name, ':', (entry at: 'label').
	outcome := self readCase: entry in: directory.
	(entry includesKey: 'read_stopped')
		ifTrue: [
			self assert: outcome first = (entry at: 'read_stopped') description: label, ' stopped ', outcome first.
			self assert: (outcome second spentOf: GtsV2WorkBudget labellingResource) <= ((entry at: 'capacity') at: 'labelling_units') description: label, ' spent above the credit' ]
		ifFalse: [
			self assert: outcome first = '' description: label, ' stopped ', outcome first.
			self assert: (outcome second spentOf: GtsV2WorkBudget labellingResource) = total description: label, ' total ', (outcome second spentOf: GtsV2WorkBudget labellingResource) printString.
			recorded := GtsCborReader decode: (GtsHex decode: (entry at: 'read_result')).
			self assert: outcome third outcomeOfFile digestOption = recorded seventh fourth description: label, ' file digest'.
			recorded seventh second doWithIndex: [ :segment :index |
				self assert: (outcome third outcomeOfSegment: index - 1) digestOption = (segment at: 16) description: label, ' segment digest' ] ]
]

{ #category : #tests }
GtsV2LabellingTest >> testOneQuadStopsAtTheStageAndCreditOfTheReference [
	"P7 2.2: one quad with a blank subject debits 55 units in its own fold at stage 3 and 55 in the file fold at stage 4."
	| name |
	name := 'read__budget__one-quad'.
	(self casesOf: 'P7' named: name) do: [ :entry |
		self assertCase: entry in: 'P7' named: name total: 110 ]
]

{ #category : #tests }
GtsV2LabellingTest >> testOneQuadLedgerEqualsTheReferenceItemByItem [
	"The ledger of the one-quad read, debit for debit, from the Python reference (stage, item, units)."
	| entry ledger expected |
	entry := (self casesOf: 'P7' named: 'read__budget__one-quad') last.
	ledger := (self readCase: entry in: 'P7') second ledger.
	expected := #( #( 'split_input' 2 ) #( 'start' 5 ) #( 'refine' 1 ) #( 'refine' 1 ) #( 'fix_sum' 9 ) #( 'certificate' 10 )
		#( 'refine' 1 ) #( 'refine' 1 ) #( 'fix_sum' 9 ) #( 'certificate' 10 ) #( 'canonical_line_sequence' 6 ) ).
	self assert: (ledger collect: [ :debit | { debit second. debit third. debit fourth } ]) asArray
		equals: ((#( 3 4 ) collect: [ :stage | expected collect: [ :item | { stage. item first. item second } ] ]) inject: #() into: [ :all :part | all , part ])
]

{ #category : #tests }
GtsV2LabellingTest >> testGuaranteedInputStopsAtTheStageAndCreditOfTheReference [
	"P3: a guaranteed input debits 1626 units in its two runs."
	(self casesOf: 'P3' named: 'labelling-limit-guaranteed') do: [ :entry |
		self assertCase: entry in: 'P3' named: 'labelling-limit-guaranteed' total: 1626 ].
	(self casesOf: 'P7' named: 'read__budget__guaranteed-quads') do: [ :entry |
		self assertCase: entry in: 'P7' named: 'read__budget__guaranteed-quads' total: 498 ]
]

{ #category : #tests }
GtsV2LabellingTest >> testPaleyGraphStopsAtTheStageAndCreditOfTheReference [
	"P3: the Paley graph on 13 vertices is not guaranteed and debits 151318 units in its two runs."
	(self casesOf: 'P3' named: 'labelling-limit-not-guaranteed') do: [ :entry |
		self assertCase: entry in: 'P3' named: 'labelling-limit-not-guaranteed' total: 151318 ].
	(self casesOf: 'P7' named: 'read__labelling__limit') do: [ :entry |
		self assertCase: entry in: 'P7' named: 'read__labelling__limit' total: 151318 ]
]

{ #category : #tests }
GtsV2LabellingTest >> testPaleyGraphDebitsTheItemTotalsOfTheReference [
	"The debits of the own fold of the Paley graph, summed by item, from the Python reference."
	| entry totals expected |
	entry := (self casesOf: 'P3' named: 'labelling-limit-not-guaranteed') at: 3.
	totals := Dictionary new.
	((self readCase: entry in: 'P3') second ledger select: [ :debit | debit second = 3 ]) do: [ :debit |
		totals at: debit third put: (totals at: debit third ifAbsent: [ 0 ]) + debit fourth ].
	expected := { 'source_id_rank' -> 104. 'split_input' -> 91. 'start' -> 234. 'refine' -> 2940. 'label_sort' -> 6372.
		'allocation_keys' -> 7840. 'key_sort' -> 23720. 'twin_test' -> 1578. 'fix_sum' -> 3770. 'split_remainder' -> 180.
		'sort_entries' -> 19656. 'certificate' -> 3006. 'search_witnesses' -> 1878. 'map_check' -> 1170.
		'canonical_line_sequence' -> 3120 }.
	self assert: totals size equals: expected size.
	expected do: [ :each | self assert: (totals at: each key) = each value description: each key ]
]

{ #category : #tests }
GtsV2LabellingTest >> testTheCubeIsLabelledAsTheReferenceDoes [
	"P7: the graph of the cube debits 13873 units in each of its two runs."
	| entry outcome |
	entry := (self casesOf: 'P7' named: 'read__labelling__limit') last.
	entry := entry copy at: 'capacity' put: ((entry at: 'capacity') copy at: 'labelling_units' put: GtsV2WorkBudget maximum; yourself); yourself.
	outcome := self readCase: entry in: 'P7'.
	self assert: (outcome second spentOf: GtsV2WorkBudget labellingResource) equals: 27746.
	self assert: (GtsHex encode: outcome third outcomeOfFile digest) equals: '159ad459adb86298dd8ced7c8c172e694588ea42231cac47d14de3d8c485b917'
]

{ #category : #tests }
GtsV2LabellingTest >> testSizeAndWeightRefusalsAreReportedAsRecorded [
	"P3 6.1 and 6.5: a fold above labelled_lines or above the labelled bytes of the read is refused with its finding and no digest; the vector records both lists."
	#( 'read__labelling__size' 'read__labelling__weight' 'read__labelling__size-guaranteed' 'read__labelling__weight-guaranteed' ) do: [ :name |
		(self casesOf: 'P7' named: name) do: [ :entry |
			| outcome recorded label |
			label := name, ':', (entry at: 'label').
			outcome := self readCase: entry in: 'P7'.
			recorded := GtsCborReader decode: (GtsHex decode: (entry at: 'read_result')).
			self assert: outcome first = '' description: label, ' stopped'.
			self assert: outcome third outcomeOfFile digestOption = recorded seventh fourth description: label, ' file digest'.
			self assert: outcome third outcomeOfFile findings asArray = (recorded seventh third select: [ :finding | finding first = 26 ]) asArray
				description: label, ' file findings'.
			recorded seventh second doWithIndex: [ :segment :index |
				self assert: (outcome third outcomeOfSegment: index - 1) digestOption = (segment at: 16) description: label, ' segment digest'.
				self assert: (outcome third outcomeOfSegment: index - 1) findings asArray = ((segment at: 18) select: [ :finding | finding first = 26 ]) asArray
					description: label, ' segment findings' ] ] ]
]

{ #category : #tests }
GtsV2LabellingTest >> testCanonicalCheckDebitsTheOwnFoldRunAgainAtStageSix [
	"P7 2.2: the canonical check of an own fold takes its labelling run again at tag 6, in the order of the first run."
	| budget source |
	budget := GtsV2WorkBudget unlimited.
	budget recordLedger.
	source := GtsV2LabellingSource
		read: ('/workspace/vectors/v2/P7/canonical__check__unused-component.with-lines.bin' asFileReference binaryReadStreamDo: [ :stream | stream upToEnd ])
		capacity: GtsV2ReadCapacity default work: budget.
	source debitCanonicalOfSegment: 0.
	self assert: (budget ledger collect: [ :debit | { debit second. debit third. debit fourth } ]) asArray
		equals: #( #( 3 'canonical_line_sequence' 9 ) #( 4 'canonical_line_sequence' 9 ) #( 6 'canonical_line_sequence' 9 ) )
]

{ #category : #tests }
GtsV2LabellingTest >> testWidthRefusalOfAnAnnotationCountIsAFindingNotAStop [
	"P3 5.1: an annotation count above 2^64 - 1 refuses the fold with refusal_width and gives no digest."
	| bytes source outcome |
	bytes := '/workspace/vectors/v2/P3/labelling-refusal-width.bin' asFileReference binaryReadStreamDo: [ :stream | stream upToEnd ].
	source := GtsV2LabellingSource read: bytes capacity: GtsV2ReadCapacity default work: GtsV2WorkBudget unlimited.
	outcome := source outcomeOfFile.
	self assert: outcome digest isNil.
	self assert: outcome findings asArray equals: { { 26. { 2. 32 }. #(1). #(1). #(1). #(1). #(1) } }
]

{ #category : #tests }
GtsV2LabellingTest >> testConversionStopsAtStageSevenAndAtTheReplayAtStageEight [
	"P9 6: with the credit 0 the conversion stops at the first debit of the labelling of step 2 (stage 7); with the credit of that labelling alone it stops at the first debit of its replay for the compaction (stage 8)."
	#( 'convert__capacity' 'convert__compaction-stop-labelling' ) do: [ :name |
		| cases total |
		cases := self casesOf: 'P9' named: name.
		total := ((cases at: 2) at: 'capacity') at: 'labelling_units'.
		cases do: [ :entry |
			| capacity budget stop |
			capacity := GtsV2ReadCapacity fromDictionary: (entry at: 'capacity').
			budget := capacity workBudget.
			stop := [ GtsV2ConversionLabelling of: (self bytesOf: entry in: 'P9') capacity: capacity work: budget. '' ]
				on: GtsV2BudgetExhausted
				do: [ :signal | GtsHex encode: signal encoding asByteArray ].
			self assert: stop = (((entry at: 'result') at: 'conversions') first at: 'read_stopped') description: name, ':', (entry at: 'label'), ' stopped ', stop ].
		self assert: (self labellingSpentAtStageSeven: (self bytesOf: (cases at: 1) in: 'P9')) = total description: name, ' step 2 total' ]
]

{ #category : #private }
GtsV2LabellingTest >> labellingSpentAtStageSeven: bytes [
	"The units that the labelling of step 2 of a conversion debits when nothing stops it."
	| budget |
	budget := GtsV2WorkBudget unlimited.
	budget recordLedger.
	GtsV2ConversionLabelling of: bytes capacity: GtsV2ReadCapacity default work: budget.
	^ (budget ledger select: [ :debit | debit second = 7 ]) inject: 0 into: [ :sum :debit | sum + debit fourth ]
]

{ #category : #tests }
GtsV2LabellingTest >> testContentDigestsOfTheFoldsAreAsRecorded [
	"P3 6.5: the content digest of each own fold and of the fold of the file, over the lines, the record lines, the blob declarations and the typed values, is the digest the vector records; a held row or record gives none."
	| names |
	names := ('/workspace/vectors/v2/P3' asFileReference children
		select: [ :each | (each basename beginsWith: 'content-digest') and: [ each extension = 'json' ] ])
		collect: [ :each | each basenameWithoutExtension ].
	self assert: names size > 10.
	names do: [ :name |
		(self casesOf: 'P3' named: name) do: [ :entry |
			| outcome recorded readable |
			outcome := self readCase: entry in: 'P3'.
			self assert: outcome first = '' description: name, ' stopped'.
			recorded := GtsCborReader decode: (GtsHex decode: (entry at: 'read_result')).
			readable := outcome third readableOrdinals.
			recorded seventh second doWithIndex: [ :segment :index |
				self
					assert: ((readable includes: index - 1)
						ifTrue: [ (outcome third outcomeOfSegment: index - 1) digestOption ]
						ifFalse: [ #(1) ]) = (segment at: 16)
					description: name, ' segment ', (index - 1) printString ].
			outcome third outcomeOfFileOrNil ifNotNil: [ :file |
				self assert: file digestOption = recorded seventh fourth description: name, ' file' ] ] ]
]

{ #category : #tests }
GtsV2LabellingTest >> testEmptyInputHasNoLabellingObservation [
	| input budget meter result |
	input := GtsV2LabellingInput terms: #() lines: #().
	budget := GtsV2WorkBudget labelling: 0 cryptographic: 0.
	budget cancelledWhen: [ true ].
	meter := GtsV2LabellingMeter budget: budget stage: 3.
	result := GtsV2Labelling label: input meter: meter.
	self assert: result positions isEmpty.
	self assert: (GtsHex encode: result digest) equals: 'bf4b40a613c1cc97ababeccefc1c1c810dde52818d8928603f2180376f06fb5e'.
	self assert: meter entries isEmpty
]

{ #category : #tests }
GtsV2LabellingTest >> testRankSplitAndStartPrecedeSharedOccurrences [
	| terms lines expected |
	terms := { { #iri. #[112] }. { #blank. #[97] }. { #blank. #[98] }. { #triple. 2. 1. 3 } }.
	lines := { { 16r40. #(4 1 4). nil. nil. nil } }.
	expected := #( #('source_id_rank' 4) #('split_input' 3) ).
	#(0 4 7) doWithIndex: [ :credit :index |
		| input meter |
		input := GtsV2ObservedLabellingInput terms: terms lines: lines.
		meter := GtsV2LabellingMeter budget: (GtsV2WorkBudget labelling: credit cryptographic: 0) stage: 3.
		self should: [ GtsV2Labelling label: input meter: meter ] raise: GtsV2BudgetExhausted.
		self assert: meter entries asArray equals: (expected first: index - 1).
		self assert: input operations equals: (#(rank split) first: index - 1) asSet ]
]

{ #category : #tests }
GtsV2LabellingTest >> testLaterComponentWaitsForItsOwnStart [
	| terms lines input meter |
	terms := { { #iri. #[112] }. { #blank. #[97] }. { #blank. #[98] } }.
	lines := { { 16r40. #(3 1 3). nil. nil. nil }. { 16r40. #(2 1 2) asOrderedCollection. nil. nil. nil } }.
	input := GtsV2ObservedLabellingInput terms: terms lines: lines.
	meter := GtsV2LabellingMeter budget: (GtsV2WorkBudget labelling: 32 cryptographic: 0) stage: 3.
	self should: [ GtsV2Labelling label: input meter: meter ] raise: GtsV2BudgetExhausted.
	self assert: meter total equals: 32.
	self assert: input operations equals: { #rank. #split. lines second } asSet.
	meter := GtsV2LabellingMeter budget: GtsV2WorkBudget unlimited stage: 3.
	self assert: (GtsHex encode: (GtsV2Labelling label: input meter: meter) digest)
		equals: '68f7ecd1e3ea0b7a6808df2c7fdafe6dc8fe2632424958397a6256eb79939e9d'.
	self assert: (meter entries select: [ :entry | entry first = 'start' ]) asArray equals: #( #('start' 3) #('start' 3) )
]
