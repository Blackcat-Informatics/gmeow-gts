"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ReadLabellingSource,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #labelling }
GtsV2ReadLabellingSource >> outcomeOfSegment: ordinal [
	"The labelling of the fold of one segment alone, as a GtsV2ReadLabellingOutcome. It debits the labelling credit of the read's work budget."
	^ self subclassResponsibility
]

{ #category : #canonical }
GtsV2ReadLabellingSource >> debitCanonicalOfSegment: ordinal [
	"Replay the labelling debit at R22. A source of recorded outcomes has no work to debit."
]

{ #category : #labelling }
GtsV2ReadLabellingSource >> outcomeOfFile [
	"The labelling of the fold of the whole file, as a GtsV2ReadLabellingOutcome."
	^ self subclassResponsibility
]

{ #category : #labelling }
GtsV2ReadLabellingSource >> foldOfFile [
	"The fold of the whole file, as a GtsV2LabellingFolded."
	^ self subclassResponsibility
]
