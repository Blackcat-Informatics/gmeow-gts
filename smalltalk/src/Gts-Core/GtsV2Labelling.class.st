"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2Labelling,
	#superclass : #Object,
	#instVars : [ 'positions', 'digest' ],
	#category : #'Gts-Core'
}

{ #category : #labelling }
GtsV2Labelling class >> label: anInput meter: aMeter [
	"The metered L1 run (L1 8.6): label the input and debit every charge of the schedule to the meter, before the operation that it measures. A debit that the credit cannot cover signals GtsV2BudgetExhausted and an observed signal GtsV2ReadCancelled; no result is returned then."
	^ self new runOn: anInput meter: aMeter
]

{ #category : #running }
GtsV2Labelling >> runOn: input meter: meter [
	| lineNodes nodes refinement incidences passes completed certificates order identity lines sequencePositions copies |
	lineNodes := input lineNodes.
	nodes := Set new.
	lineNodes do: [ :held | nodes addAll: held ].
	meter debit: 'source_id_rank' units: (GtsV2WorkBudget rounds: nodes size)
		* (nodes inject: 0 into: [ :sum :node | sum + 1 + (GtsV2WorkBudget blocks: (input nodeSources at: node) size) ]).
	meter debit: 'split_input' units: nodes size + (lineNodes count: [ :held | held isEmpty not ]).
	refinement := GtsV2LabellingRefinement on: input.
	incidences := refinement incidencesOf: (1 to: input size) fixed: Dictionary new.
	"Pass 1: the search-free pass. The start is debited once for each component."
	passes := OrderedCollection new.
	(refinement componentsOfByNode: incidences first byLine: incidences second) do: [ :pair |
		| fresh partition search |
		meter debit: 'start' units: (pair second inject: 0 into: [ :sum :line |
			sum + 1 + (GtsV2WorkBudget blocks: (input freeShapeOf: line) first) ]).
		fresh := GtsV2LabellingTee on: meter.
		partition := refinement refineComponentNodes: pair first lines: pair second
			byNode: incidences first byLine: incidences second meter: fresh.
		search := GtsV2LabellingSearch input: input refinement: refinement top: partition.
		(GtsV2LabellingSearchFree search: search meter: meter) run.
		passes add: { search. fresh entries } ].
	"Pass 2: the walk. The fresh refinement of a component is debited again."
	completed := OrderedCollection new.
	passes do: [ :pass |
		| walked |
		meter replay: pass second.
		walked := (GtsV2LabellingWalk search: pass first meter: meter) run.
		completed add: walked first ].
	certificates := completed collect: [ :call |
		{ GtsBlake3 deriveWith: 'nested-refinement-labelling 1 component' bytes: call certificateBytes. call } ].
	meter debit: 'component_order' units: (GtsV2WorkBudget rounds: certificates size) * 6 * certificates size.
	order := GtsV2LabellingOrder sorted: certificates by: [ :a :b |
		| c |
		c := GtsV2LabellingOrder compare: a first with: b first.
		c = 0 ifTrue: [ GtsV2LabellingOrder compare: a second smallestSource with: b second smallestSource ] ifFalse: [ c ] ].
	positions := Dictionary new.
	order do: [ :entry | entry second orderedNodes do: [ :node | positions at: node put: positions size ] ].
	lines := input size.
	meter debit: 'canonical_line_sequence' units: (1 + (GtsV2WorkBudget rounds: lines))
		* ((1 to: lines) inject: 0 into: [ :sum :line |
			| shape |
			shape := input freeShapeOf: line.
			sum + 1 + (GtsV2WorkBudget blocks: shape first + (8 * shape second)) ]).
	digest := input sequenceDigestOf: positions.
	^ self
]

{ #category : #accessing }
GtsV2Labelling >> positions [
	"The canonical position of each blank node, by its rank in the source order."
	^ positions
]

{ #category : #accessing }
GtsV2Labelling >> digest [
	"The digest of the positioned sequence: the content digest of the labelled fold."
	^ digest
]
