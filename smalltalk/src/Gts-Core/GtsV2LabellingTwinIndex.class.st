"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingTwinIndex,
	#superclass : #Object,
	#instVars : [ 'input', 'incident', 'charges', 'names', 'encoded' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingTwinIndex class >> input: anInput lines: lines [
	"An exact line-set index scoped to the lines of one top component."
	^ self new setInput: anInput lines: lines
]

{ #category : #initialization }
GtsV2LabellingTwinIndex >> setInput: anInput lines: lines [
	input := anInput.
	incident := Dictionary new.
	charges := Dictionary new.
	names := Dictionary new.
	encoded := Set new.
	lines do: [ :line |
		(input lineNodes at: line) do: [ :node |
			(incident at: node ifAbsentPut: [ Set new ]) add: line.
			names at: node ifAbsentPut: [ names size ] ].
		charges at: line put: 1 + (GtsV2WorkBudget blocks: (input freeShapeOf: line) first) ].
	charges keysDo: [ :line | encoded add: (input maskOf: line fixed: names) ].
	^ self
]

{ #category : #private }
GtsV2LabellingTwinIndex >> affectedBy: left and: right [
	| affected |
	affected := (incident at: left ifAbsent: [ Set new ]) copy.
	affected addAll: (incident at: right ifAbsent: [ Set new ]).
	^ affected
]

{ #category : #accessing }
GtsV2LabellingTwinIndex >> chargeOf: left and: right [
	"The twin units of a test of the pair, before it is made."
	^ (self affectedBy: left and: right) inject: 0 into: [ :sum :line | sum + (charges at: line) ]
]

{ #category : #testing }
GtsV2LabellingTwinIndex >> transposes: left and: right [
	"Whether exchanging the two nodes keeps every affected line in the set."
	| overlay |
	overlay := Dictionary new.
	overlay at: left put: (names at: right); at: right put: (names at: left).
	^ self matches: (self affectedBy: left and: right) overlay: overlay
]

{ #category : #testing }
GtsV2LabellingTwinIndex >> preserves: moved [
	"Whether an exact permutation, a dictionary from node to image, keeps every affected line in the set."
	| affected overlay |
	(moved keys asSet = moved values asSet and: [ moved keys allSatisfy: [ :node | names includesKey: node ] ])
		ifFalse: [ ^ false ].
	affected := Set new.
	moved keysDo: [ :node | affected addAll: (incident at: node ifAbsent: [ #() ]) ].
	overlay := Dictionary new.
	moved keysAndValuesDo: [ :node :image | overlay at: node put: (names at: image) ].
	^ self matches: affected overlay: overlay
]

{ #category : #private }
GtsV2LabellingTwinIndex >> matches: affected overlay: overlay [
	^ affected allSatisfy: [ :line | encoded includes: (input maskOf: line fixed: names overlay: overlay) ]
]
