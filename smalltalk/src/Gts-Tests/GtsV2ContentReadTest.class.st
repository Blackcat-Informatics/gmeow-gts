"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ContentReadTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #accessing }
GtsV2ContentReadTest >> defaultTimeLimit [
	^ 30 minutes
]

{ #category : #tests }
GtsV2ContentReadTest >> testCborDiffNamesTheFirstDifferingPath [
	| expected actual |
	expected := { 2. 1. #(). #(1). #(1). { #(). #() }. { 2. { { 0. 0. 5. #(1). #(1). #(1). #(1). #(1). 1. 3. 0. 0. 0. #(). #(). #(1). { { 1. 11. 3. #(1). 1. #(1). #(1). #(). #(1). #(). #() } }. #() } }. #(). #(1). #(1 0). 4. 0 } }.
	actual := GtsCborReader decode: (GtsCborWriter encode: expected).
	self assert: (GtsV2CborDiff firstDifferenceBetween: expected and: actual) isNil.
	((actual at: 7) at: 2) first at: 17 put: { { 1. 11. 3. #(1). 2. #(1). #(1). #(). #(1). #(). #() } }.
	self assert: ((GtsV2CborDiff firstDifferenceBetween: expected and: actual) beginsWith: 'file.segments[0].frames[0].link expected 1 actual 2')
]

{ #category : #tests }
GtsV2ContentReadTest >> testWorkBudgetCasesAreReadByTheContentReader [
	"P7 2.2: every budget case of registry 1 is stopped or read as recorded, comparing the complete encoded read_result.
	The labelling of the folds is the reader's own; only the canonical results come from the vector's record."
	| failures |
	failures := OrderedCollection new.
	#( 'read__budget__signature' 'read__budget__signatures-repeated' 'read__budget__cancelled'
		'read__budget__one-quad' 'read__budget__guaranteed-quads' ) do: [ :name |
		(GtsV2ReadCorpus casesOf: (GtsV2ReadCorpus root / 'P7' / (name, '.json'))) do: [ :aCase |
			| outcome |
			outcome := GtsV2ReadCorpus run: aCase in: 'P7'.
			outcome first = #pass ifFalse: [
				failures add: name, ':', (aCase at: 'label'), ' ', outcome printString ] ] ].
	self assert: failures isEmpty description: failures printString
]

{ #category : #tests }
GtsV2ContentReadTest >> testP2FindingReadResultsAreRebuiltExceptTheRecordedGaps [
	"P2: one case per finding and per registry value of the whole access. The reader skips honoured marks. The two gaps are the storage tag 3 and the item kind 6, which the vectors record as unregistered_value for a segment of registry 1 read at registry 3, where P1-40b, P1 2.4 and P2-57 give forbidden_combination because registry 3 defines both."
	self assertPart: 'P2' failsOnlyIn: #( 'registry__unknown__item_kind.json' 'registry__unknown__storage_kind.json' )
]

{ #category : #tests }
GtsV2ContentReadTest >> testP5ReadResultsAreRebuiltExceptTheRecordedGaps [
	"P5: index claims, parity, recovery and proofs of the whole access, the closing index compared with the labelling of the own fold. Registry version 3 includes structural indexes."
	self assertPart: 'P5' failsOnlyIn: #()
]

{ #category : #tests }
GtsV2ContentReadTest >> testP7ReadResultsAreRebuiltInFull [
	"P7: every whole-access case with a recorded result, including the work-budget cases, the sealed cases and the compaction sources, is rebuilt byte for byte. The labelling is the reader's own; only the canonical results come from the vector's record."
	self assertPart: 'P7' failsOnlyIn: #()
]

{ #category : #tests }
GtsV2ContentReadTest >> testDistEvidenceAndStreamProfileChecksAreRebuiltInFull [
	"PF-dist, PF-evidence and PF-stream: each check of the three profiles, the profile_not_checked of a profile the access excludes, and the claims that run fewer checks, rebuilt byte for byte."
	self assertPart: 'PF-dist' failsOnlyIn: #().
	self assertPart: 'PF-evidence' failsOnlyIn: #().
	self assertPart: 'PF-stream' failsOnlyIn: #()
]

{ #category : #tests }
GtsV2ContentReadTest >> testFilesAndRollsetProfileChecksAreRebuiltInFull [
	"PF-files and PF-rollset judge the visible dataset of the fold of the whole file once, at the last segment that declares the profile: each check, the statements a suppression hides and the second segment of a file, rebuilt byte for byte."
	self assertPart: 'PF-files' failsOnlyIn: #().
	self assertPart: 'PF-rollset' failsOnlyIn: #()
]

{ #category : #tests }
GtsV2ContentReadTest >> testContainerProfileChecksAreRebuiltInFull [
	"PF-container judges the visible dataset and the graph states that its exports name, once for the file, and the canonical claim of each segment header. Every case is rebuilt byte for byte."
	self assertPart: 'PF-container' failsOnlyIn: #()
]

{ #category : #tests }
GtsV2ContentReadTest >> testP6ReadResultsAreRebuiltExceptTheRecordedGaps [
	"P6: the signature cases of the whole access. The labelling and canonical results of the vector's own record are fed to the read; every other field is compared."
	self assertPart: 'P6' failsOnlyIn: #()
]

{ #category : #tests }
GtsV2ContentReadTest >> testP4BlobReadResultsAreRebuiltExceptTheRecordedGaps [
	"P4: units, recipes, values and packs of the whole access. The entry listed is the gap of the reader: the finding that a pack member names a unit twice."
	self assertPart: 'P4' failsOnlyIn: #( 'pack-member-digest.json' )
]

{ #category : #tests }
GtsV2ContentReadTest >> testP3GraphReadResultsAreRebuiltExceptTheRecordedGaps [
	"P3: terms, rows, bindings and suppression of the whole access, resolved against the final graph, with the sealed frames opened. Every case is rebuilt."
	self assertPart: 'P3' failsOnlyIn: #()
]

{ #category : #private }
GtsV2ContentReadTest >> assertPart: part failsOnlyIn: gaps [
	| failing unexpected resolved |
	failing := GtsV2ReadCorpus failingEntriesIn: part.
	unexpected := failing keys reject: [ :name | gaps includes: name ].
	self assert: unexpected isEmpty description: part, ' fails in ', (unexpected collect: [ :name | name, ' ', (failing at: name) ]) printString.
	resolved := gaps reject: [ :name | failing includesKey: name ].
	self assert: resolved isEmpty description: part, ' no longer fails in ', resolved printString
]

{ #category : #tests }
GtsV2ContentReadTest >> testStructuralIndexWriter [
	"Recreate the complete P5 segment from its ordinary content frames."
	| writer expected walker offset limit |
	expected := (GtsV2ReadCorpus root / 'P5' / 'structural-index-claims-hold.bin')
		binaryReadStreamDo: [ :stream | stream upToEnd ].
	writer := GtsV2SegmentWriter new.
	self should: [ writer bytes ] raise: GtsArchiveError.
	walker := GtsV2CborWalker on: expected.
	limit := expected size + 1.
	offset := walker itemEndAt: 1 limit: limit.
	[ offset < limit ] whileTrue: [
		| end item |
		end := walker itemEndAt: offset limit: limit.
		item := GtsCborReader decode: (expected copyFrom: offset to: end - 1).
		item first = 2 ifTrue: [
			item second = 14 ifTrue: [ writer commit ].
			item second < 14 ifTrue: [
				writer appendType: item second content: item fifth payload: (item at: 9) ] ].
		offset := end ].
	writer closeWithStructuralIndex.
	self assert: writer bytes equals: expected.
	self should: [ writer commit ] raise: GtsArchiveError
]

{ #category : #tests }
GtsV2ContentReadTest >> testStructuralIndexPackDirectory [
	"A chunk in the second ordinary frame has pack position one and member index zero."
	| writer digest body payload bytes walker at frame claims result |
	body := #[97 98 99].
	digest := GtsBlake3 deriveWith: 'gts2 unit' bytes: body.
	payload := GtsCborWriter encode: { { { 1. { digest }. body size } }. body }.
	writer := GtsV2SegmentWriter new.
	writer commit.
	writer appendType: 13 content: { 1. body size } payload: payload.
	writer commit.
	writer closeWithStructuralIndex.
	bytes := writer bytes.
	walker := GtsV2CborWalker on: bytes.
	at := 1.
	4 timesRepeat: [ at := walker itemEndAt: at limit: bytes size + 1 ].
	frame := GtsCborReader decode: (bytes copyFrom: at to: (walker itemEndAt: at limit: bytes size + 1) - 1).
	claims := GtsCborReader decode: (frame at: 9).
	self assert: claims fourth equals: { { digest. 1. 0 } }.
	result := (GtsV2ContentRead on: bytes) readers: 1 registryVersion: 3; result.
	self assert: ((result seventh second first at: 17) last at: 11) isEmpty
]

{ #category : #tests }
GtsV2ContentReadTest >> testNestingCasesMatchTheirRecordedReadResults [
	"P1 6.3a and P8 7.2 DEPTH: every case of the nesting entries of P1 and of P8 is rebuilt to its recorded read result: the segment ends before a refused top-level item, a broken or stopped frame keeps its refusal, a content value stands before it, and a sealed frame has the outcome of a clear frame of its inner type."
	| failing |
	failing := OrderedCollection new.
	#( #('P1' 'nesting-') #('P8' 'p8-nesting-depth') ) do: [ :pair |
		((GtsV2ReadCorpus entriesIn: pair first) select: [ :entry | entry first beginsWith: pair second ]) do: [ :entry |
			(GtsV2ReadCorpus casesOf: entry second) do: [ :aCase | | outcome |
				outcome := GtsV2ReadCorpus run: aCase in: pair first.
				outcome first = #pass ifFalse: [
					failing add: entry first, ':', (aCase at: 'label' ifAbsent: [ '' ]), ' ', outcome second asString ] ] ] ].
	self assert: failing isEmpty description: failing printString
]
