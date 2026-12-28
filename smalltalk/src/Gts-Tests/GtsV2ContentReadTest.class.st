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
GtsV2ContentReadTest >> testP1ReadResultsAreRebuiltExceptTheRecordedGaps [
	"P1: framing, openers, links and healing, the nesting bound and resynchronisation. The five gaps are records that disagree with the text for the reader version or the code that they name: a hash algorithm that no version registers, in an opener of registry version 2, is unregistered_value for a reader of version 3 (P1 2.7), before the lineage is read; the signature algorithm 1 is below the lower bound of its enumeration, so it is unregistered_value (P2-1, P2-63), before the type of the next field; and a mark that names the finding 50 is applicable for a reader of version 3 (P1-96), so it is not counted as ignored."
	self assertPart: 'P1' failsOnlyIn: #( 'header-previous-head-unheld-algorithm.json' 'resync-previous-head-unheld-algorithm.json' 'marks-filler-no-effect.json' 'marks-torn-tail-recorded.json' 'marks-registry-version-not-raised.json' )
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
GtsV2ContentReadTest >> testP7ReadResultsAreRebuiltExceptTheRecordedGaps [
	"P7: every case with a recorded result, whole or forward, including the work-budget cases, the sealed cases and the compaction sources, is rebuilt byte for byte. The labelling is the reader's own; only the canonical results come from the vector's record. The two entries with a gap hold read_stopped cases whose debits belong to the result at an earlier input point: a signature before the witness of its frame arrives, and a recovered segment that a later item excludes. This reader takes the whole input as one point, so those cases, named here, give a result. Every other case of the entries is rebuilt."
	| gaps |
	gaps := {
		'stream-pending-signature-budget.json' -> #( 'healed-subject-640' ).
		'stream-recovered-segment-budget.json' -> #( 'credit-595' 'credit-663' ) }.
	self assertPart: 'P7' failsOnlyIn: (gaps collect: [ :gap | gap key ]).
	gaps do: [ :gap |
		| failing |
		failing := (GtsV2ReadCorpus casesOf: (GtsV2ReadCorpus root / 'P7' / gap key)) reject: [ :aCase |
			aCase at: 'input_edit' ifPresent: [ :edit |
				"The one edit: the bytes before the healed frame's witness, then the opener of the file again."
				| bytes |
				bytes := GtsV2ReadCorpus inputOf: (Dictionary newFrom: { 'input_file' -> (edit at: 'file') }) in: 'P7'.
				aCase at: 'input_bytes' put: (bytes first: 3540) , (bytes first: 11) ].
			(GtsV2ReadCorpus run: aCase in: 'P7') first = #pass ].
		self assert: (failing collect: [ :aCase | aCase at: 'label' ]) asArray equals: gap value ]
]

{ #category : #tests }
GtsV2ContentReadTest >> testP8ReadResultsAreRebuiltExceptTheRecordedGaps [
	"P8: every case with a recorded result, the inner records in byte order, the scope of a seal and the sealed packs among them, is rebuilt byte for byte. The two gaps are vectors whose folds hold no line and whose recorded content digest is not that of the empty sequence (P3 8.1)."
	self assertPart: 'P8' failsOnlyIn: #( 'p8-members-first-below-boundary.json' 'p8-members-first-names-neighbour.json' )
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
GtsV2ContentReadTest >> testP4BlobReadResultsAreRebuiltInFull [
	"P4: units, recipes, values and packs, with one finding for each pack member whose unit fails its digest."
	self assertPart: 'P4' failsOnlyIn: #()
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
	writer := GtsV2SegmentWriter structural.
	self should: [ writer bytes ] raise: GtsArchiveError.
	self should: [ GtsV2SegmentWriter new closeWithStructuralIndex ] raise: GtsArchiveError.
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
	writer := GtsV2SegmentWriter structural.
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
