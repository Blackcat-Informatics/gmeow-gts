"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingRecords,
	#superclass : #GtsV2RecordFold,
	#instVars : [ 'held' ],
	#category : #'Gts-Core'
}

{ #category : #folding }
GtsV2LabellingRecords >> fold: frames over: aGraphFold scope: aScope [
	| found |
	found := super fold: frames over: aGraphFold scope: aScope.
	held := found anySatisfy: [ :finding | finding third = 25 ].
	^ found
]

{ #category : #matching }
GtsV2LabellingRecords >> matchSuppressions [
	"The labelling reads every record whether or not it hides a line, so no match is made."
]

{ #category : #accessing }
GtsV2LabellingRecords >> held [
	"Whether a record named a term that stayed opaque (P3 6.5): the content digest is then absent."
	^ held
]

{ #category : #accessing }
GtsV2LabellingRecords >> boundBindings [
	"The distinct resolved bindings as { term. referent }."
	^ bindings asSet
]

{ #category : #accessing }
GtsV2LabellingRecords >> suppressionEntries [
	"The distinct resolved suppression entries as { kind. terms. graph. referent }."
	^ (suppressions collect: [ :each | each first ]) asSet
]

{ #category : #accessing }
GtsV2LabellingRecords >> groundTerms [
	"The terms no pool holds: { #pair. frame. label } and { #gtriple. subject. predicate. object }."
	^ ground asArray
]
