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
	"P2: one case per finding and per registry value of the whole access. The reader skips honoured marks. The remaining gap is an anchored count after a forbidden registry version."
	self assertPart: 'P2' failsOnlyIn: #( 'registry__version__forbidden.json' )
]

{ #category : #tests }
GtsV2ContentReadTest >> testP5ReadResultsAreRebuiltExceptTheRecordedGaps [
	"P5: index claims, parity, recovery and proofs of the whole access, the closing index compared with the labelling of the own fold. The entries listed are the gaps of the reader: index claims of a segment above the reader's registry version, and the registry version 3 structural index, which this reader does not implement."
	self assertPart: 'P5' failsOnlyIn: #( 'index-after-stop.json' 'recover-header.json' 'structural-index-claims-false.json' 'structural-index-claims-hold.json' 'structural-index-statistics-malformed.json' )
]

{ #category : #tests }
GtsV2ContentReadTest >> testP7ReadResultsAreRebuiltInFull [
	"P7: every whole-access case with a recorded result, including the work-budget cases, the sealed cases and the compaction sources, is rebuilt byte for byte. The labelling is the reader's own; only the canonical results come from the vector's record."
	self assertPart: 'P7' failsOnlyIn: #( 'idx-structural-index.json' )
]

{ #category : #tests }
GtsV2ContentReadTest >> testP6ReadResultsAreRebuiltExceptTheRecordedGaps [
	"P6: the signature cases of the whole access. The labelling and canonical results of the vector's own record are fed to the read; every other field is compared. The remaining gap is a parity frame whose transparency is not a boolean."
	self assertPart: 'P6' failsOnlyIn: #( 'parity-transparent-not-bool-signed.json' )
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
