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
GtsV2ReadLabellingSource >> deferCanonicalOfSegment: ordinal [
	"The canonical check of the segment ran the labelling of its own fold: its debit is made in the closing phase of the read. A source that debits nothing ignores it."
]

{ #category : #canonical }
GtsV2ReadLabellingSource >> flushCanonical [
	"Make the debits that the canonical checks deferred, in segment order."
]

{ #category : #labelling }
GtsV2ReadLabellingSource >> outcomeOfFile [
	"The labelling of the fold of the whole file, as a GtsV2ReadLabellingOutcome."
	^ self subclassResponsibility
]
