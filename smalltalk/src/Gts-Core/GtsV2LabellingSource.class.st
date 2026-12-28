"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingSource,
	#superclass : #GtsV2ReadLabellingSource,
	#instVars : [ 'report', 'content', 'work', 'capacity', 'usedWeight', 'weightRefused', 'outcomes', 'meters', 'fileFolded' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingSource class >> on: aWireFindings work: aWorkBudget capacity: aReadCapacity [
	"The labelling of the folds of a read whose wire pass is done: the own fold of each segment at stage 3 and the fold of the file at stage 4, debited to the labelling credit of the work budget."
	^ self new setReport: aWireFindings work: aWorkBudget capacity: aReadCapacity
]

{ #category : #reading }
GtsV2LabellingSource class >> read: aByteArray capacity: aReadCapacity work: aWorkBudget [
	"Run a read of the bytes under the work budget: the keyless wire pass, the own-fold labelling of each segment at stage 3 and the file-fold labelling at stage 4. Answers the source, which holds the outcomes. A debit that its credit cannot cover signals GtsV2BudgetExhausted and the caller's signal signals GtsV2ReadCancelled."
	| wire |
	wire := (GtsV2Wire inspect: aByteArray budget: aReadCapacity payloadBudget)
		typedWireFindingsHeld: #() trusted: #() work: aWorkBudget.
	^ (self on: wire work: aWorkBudget capacity: aReadCapacity) run
]

{ #category : #initialization }
GtsV2LabellingSource >> setReport: aWireFindings work: aWorkBudget capacity: aReadCapacity [
	report := aWireFindings.
	content := GtsV2LabellingContent on: aWireFindings.
	work := aWorkBudget.
	capacity := aReadCapacity.
	usedWeight := 0.
	weightRefused := false.
	outcomes := Dictionary new.
	meters := Dictionary new.
	^ self
]

{ #category : #reading }
GtsV2LabellingSource >> run [
	"Label the own fold of each readable segment and then the fold of the file, as a read does: a file with no segment, or one that the item limit cut short, has no fold to label (P7 1.2)."
	content readableOrdinals do: [ :ordinal | self outcomeOfSegment: ordinal ].
	(report segmentCount > 0 and: [ report fileEnd ~= 7 ]) ifTrue: [ self outcomeOfFile ]
]

{ #category : #accessing }
GtsV2LabellingSource >> segmentCount [
	"The number of segments of the read; only the readable ones have an own fold."
	^ report segmentCount
]

{ #category : #accessing }
GtsV2LabellingSource >> readableOrdinals [
	^ content readableOrdinals
]

{ #category : #labelling }
GtsV2LabellingSource >> outcomeOfSegment: ordinal [
	"Each fold is labelled once: a second request answers the same outcome and debits nothing."
	^ outcomes at: ordinal ifAbsent: [
		work boundary.
		outcomes at: ordinal put: (self outcomeOf: [ content ownFoldOf: ordinal ] key: ordinal stage: 3) ]
]

{ #category : #labelling }
GtsV2LabellingSource >> outcomeOfFile [
	^ outcomes at: #file ifAbsent: [
		work boundary.
		outcomes at: #file put: (self outcomeOf: [ self fileFold ] key: #file stage: 4) ]
]

{ #category : #private }
GtsV2LabellingSource >> fileFold [
	"In a file consisting of one readable segment, the term and value scopes coincide. A record can resolve a state referent only in the file fold."
	^ fileFolded ifNil: [ fileFolded := self formFileFold ]
]

{ #category : #private }
GtsV2LabellingSource >> formFileFold [
	(report segmentCount = 1 and: [ (content readableOrdinals includes: 0) and: [ report labellingRecordFrames isEmpty ] ]) ifTrue: [
		outcomes at: 0 ifPresent: [ :own |
			own labelled ifNotNil: [ :pair | ^ pair first ] ] ].
	^ content fileFold
]

{ #category : #accessing }
GtsV2LabellingSource >> usedWeight [
	"The bytes of labelled lines the read weighed and counted against labelled_bytes_per_read."
	^ usedWeight
]

{ #category : #labelling }
GtsV2LabellingSource >> foldOfFile [
	"The fold of the whole file, which the profile checks of the whole file judge; a fold that the labelling refused for its size or weight is still the fold of the file."
	self outcomeOfFile.
	^ fileFolded
]

{ #category : #labelling }
GtsV2LabellingSource >> outcomeOfFileOrNil [
	"The outcome of the fold of the file when a read has labelled it, or nil: a file with no segment, or one that the item limit cut short, has none."
	^ outcomes at: #file ifAbsent: [ nil ]
]

{ #category : #private }
GtsV2LabellingSource >> refused: code [
	"The outcome of a refused fold: no digest and the labelling_refused finding of its reason (P7 1.4)."
	^ GtsV2LabellingOutcome digest: nil findings: { { 26. { 2. code }. #(1). #(1). #(1). #(1). #(1) } }
]

{ #category : #private }
GtsV2LabellingSource >> outcomeOf: foldBlock key: key stage: stage [
	"Check the size and the weight of a fold against the capacity, then label it under the stage tag (P3 6.1 and 6.5)."
	| folded weight meter labelling input outcome |
	folded := foldBlock value.
	folded foldedSize > (capacity at: 'labelled_lines') ifTrue: [ ^ self refused: 85 ].
	weightRefused ifTrue: [ ^ self refused: 91 ].
	weight := folded weight.
	usedWeight + weight > (capacity at: 'labelled_bytes_per_read') ifTrue: [
		weightRefused := true.
		^ self refused: 91 ].
	usedWeight := usedWeight + weight.
	input := [ folded input ]
		on: GtsV2LabellingRefused
		do: [ :refusal |
			refusal kind = 'term_node' ifTrue: [ ^ self refused: 92 ].
			refusal kind = 'width' ifTrue: [ ^ self refused: 32 ].
			refusal pass ].
	folded widthRefused ifTrue: [ ^ self refused: 32 ].
	meter := GtsV2LabellingMeter budget: work stage: stage.
	meters at: key put: meter.
	labelling := GtsV2Labelling label: input meter: meter.
	outcome := GtsV2LabellingOutcome
		digest: (folded held ifTrue: [ nil ] ifFalse: [ labelling digest ])
		findings: #().
	outcome labelled: { folded. labelling }.
	outcome statistics: (Dictionary new
		at: #lines put: folded lineCount;
		at: #records put: folded recordCount;
		at: #blanks put: folded blankCount;
		at: #predicates put: folded predicateOccurrences;
		yourself).
	^ outcome
]

{ #category : #canonical }
GtsV2LabellingSource >> debitCanonicalOfSegment: ordinal [
	"R22 replays this segment's own-fold labelling before the closing phase of the next segment."
	meters at: ordinal ifPresent: [ :meter |
		(GtsV2LabellingMeter budget: work stage: 6) replay: meter entries ]
]
