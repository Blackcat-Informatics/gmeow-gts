"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingMeter,
	#superclass : #Object,
	#instVars : [ 'budget', 'stage', 'entries' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingMeter class >> budget: aWorkBudget stage: aStage [
	"The debits of one L1 run, made against the labelling credit under the stage tag."
	^ self new setBudget: aWorkBudget stage: aStage
]

{ #category : #initialization }
GtsV2LabellingMeter >> setBudget: aWorkBudget stage: aStage [
	budget := aWorkBudget.
	stage := aStage.
	entries := OrderedCollection new.
	^ self
]

{ #category : #accessing }
GtsV2LabellingMeter >> entries [
	"The debits of the run as { item. units }, in order, without the debits of zero units."
	^ entries
]

{ #category : #debiting }
GtsV2LabellingMeter >> debit: item units: units [
	budget debit: GtsV2WorkBudget labellingResource stage: stage item: item units: units.
	units > 0 ifTrue: [ entries add: { item. units } ]
]

{ #category : #debiting }
GtsV2LabellingMeter >> replay: recorded [
	"Debit the entries of an earlier run of the same input, in order."
	recorded do: [ :entry | self debit: entry first units: entry second ]
]

{ #category : #accessing }
GtsV2LabellingMeter >> total [
	^ entries inject: 0 into: [ :sum :entry | sum + entry second ]
]
