"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingGraph,
	#superclass : #GtsV2GraphFold,
	#instVars : [ 'counts', 'widthRefused', 'heldRows', 'terms', 'predicateRows' ],
	#category : #'Gts-Core'
}

{ #category : #initialization }
GtsV2LabellingGraph >> initialize [
	super initialize.
	counts := Dictionary new.
	widthRefused := false.
	heldRows := false.
	terms := OrderedCollection new.
	predicateRows := Dictionary new
]

{ #category : #segments }
GtsV2LabellingGraph >> termsOf: ordinal [
	^ segments at: ordinal ifAbsentPut: [
		| resolved |
		resolved := GtsV2LabellingTerms fold: self segment: ordinal.
		terms add: resolved.
		resolved ]
]

{ #category : #accessing }
GtsV2LabellingGraph >> dictionaries [
	^ terms
]

{ #category : #lines }
GtsV2LabellingGraph >> addRow: row count: count [
	"Fold a row; the counts of the annotation rows with the same key sum, to at most 2^64 - 1 (P3 5.1)."
	| sum |
	row first = #quad ifTrue: [ predicateRows at: (row at: 3) put: (predicateRows at: (row at: 3) ifAbsent: [ 0 ]) + 1 ].
	row first = #annotation ifFalse: [ ^ self addRow: row ].
	sum := (counts at: row ifAbsent: [ 0 ]) + count.
	sum > GtsV2LabellingInput maxUint ifTrue: [ widthRefused := true ].
	counts at: row put: (sum min: GtsV2LabellingInput maxUint).
	^ self addRow: row
]

{ #category : #accessing }
GtsV2LabellingGraph >> predicateRows [
	"The accepted quad rows per predicate, a repeated row counted each time (P5, the statistics claim): pooled term -> count."
	^ predicateRows
]

{ #category : #lines }
GtsV2LabellingGraph >> noteHeld [
	heldRows := true
]

{ #category : #accessing }
GtsV2LabellingGraph >> heldRows [
	^ heldRows
]

{ #category : #accessing }
GtsV2LabellingGraph >> widthRefused [
	^ widthRefused
]

{ #category : #accessing }
GtsV2LabellingGraph >> countOf: row [
	^ counts at: row ifAbsent: [ nil ]
]
