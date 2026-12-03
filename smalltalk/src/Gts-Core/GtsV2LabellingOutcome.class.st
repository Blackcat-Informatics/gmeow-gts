"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingOutcome,
	#superclass : #GtsV2ReadLabellingOutcome,
	#instVars : [ 'statistics', 'labelled' ],
	#category : #'Gts-Core'
}

{ #category : #accessing }
GtsV2LabellingOutcome >> statistics [
	"What the labelling counted of the fold, as a Dictionary with #lines, #records, #blanks and #predicates ({ pooled term. count } of the quad lines), or nil when the fold was refused; the statistics of an index claim (P6) are these."
	^ statistics
]

{ #category : #accessing }
GtsV2LabellingOutcome >> statistics: aDictionary [
	statistics := aDictionary
]

{ #category : #accessing }
GtsV2LabellingOutcome >> labelled [
	"{ folded fold. labelling } of a fold that was labelled, whether or not its digest is held back; nil when the fold was refused."
	^ labelled
]

{ #category : #accessing }
GtsV2LabellingOutcome >> labelled: aPair [
	labelled := aPair
]
