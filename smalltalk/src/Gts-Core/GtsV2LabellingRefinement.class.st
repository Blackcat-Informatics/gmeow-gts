"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingRefinement,
	#superclass : #Object,
	#instVars : [ 'input' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingRefinement class >> on: aLabellingInput [
	"Incidence components and ordered colour refinement of L1, with the debits of L1 8.6."
	^ self new setInput: aLabellingInput
]

{ #category : #initialization }
GtsV2LabellingRefinement >> setInput: aLabellingInput [
	input := aLabellingInput
]

{ #category : #incidences }
GtsV2LabellingRefinement >> incidencesOf: lines fixed: fixed [
	"The labels of the free occurrences as { by node. by line }: node to line to label, and line to node to label."
	| byNode byLine |
	byNode := Dictionary new.
	byLine := Dictionary new.
	lines do: [ :line |
		(input lineNodes at: line) ifNotEmpty: [
			byLine at: line put: (input incidencesOf: line fixed: fixed) ] ].
	byLine keysAndValuesDo: [ :line :labels |
		labels keysAndValuesDo: [ :node :label | (byNode at: node ifAbsentPut: [ Dictionary new ]) at: line put: label ] ].
	^ { byNode. byLine }
]

{ #category : #incidences }
GtsV2LabellingRefinement >> componentsOfByNode: byNode byLine: byLine [
	"The connected components as { node set. line set }, in the order of their least node."
	| unseen result |
	unseen := byNode keys asSet.
	result := OrderedCollection new.
	(GtsV2LabellingOrder sorted: byNode keys) do: [ :first |
		(unseen includes: first) ifTrue: [
			| pending nodes lines |
			pending := OrderedCollection with: first.
			unseen remove: first.
			nodes := Set with: first.
			lines := Set new.
			[ pending isEmpty ] whileFalse: [
				(byNode at: pending removeLast) keysDo: [ :line |
					(lines includes: line) ifFalse: [
						lines add: line.
						(byLine at: line) keysDo: [ :neighbour |
							(unseen includes: neighbour) ifTrue: [
								unseen remove: neighbour.
								pending add: neighbour.
								nodes add: neighbour ] ] ] ] ].
			result add: { nodes. lines } ] ].
	^ result
]

{ #category : #refining }
GtsV2LabellingRefinement >> refineComponentNodes: componentNodes lines: componentLines byNode: byNode byLine: byLine meter: meter [
	"The fresh start of a component: the lines are split by their free encoding, then the partition is refined to stability."
	| initial startUnits nodes lines queue |
	initial := Dictionary new.
	startUnits := 0.
	componentLines do: [ :line |
		| encoded |
		encoded := input maskOf: line fixed: Dictionary new.
		(initial at: encoded ifAbsentPut: [ Set new ]) add: line.
		startUnits := startUnits + 1 + (GtsV2WorkBudget blocks: encoded size) ].
	nodes := GtsV2LabellingPartition groups: { componentNodes }.
	lines := GtsV2LabellingPartition groups: ((GtsV2LabellingOrder sorted: initial keys) collect: [ :encoded | initial at: encoded ]).
	queue := Heap new.
	queue add: 0.
	lines cells keysDo: [ :colour | queue add: (1 bitShift: 48) + colour ].
	^ self refineNodes: nodes lines: lines byNode: byNode byLine: byLine queue: queue startUnits: startUnits meter: meter
]

{ #category : #refining }
GtsV2LabellingRefinement >> refineNodes: nodes lines: lines byNode: byNode byLine: byLine queue: queue startUnits: startUnits meter: meter [
	"Refine until the queue of splitters is empty. A queue entry is its side times 2^48 plus its colour."
	| queued refinementUnits |
	queued := queue asSet.
	refinementUnits := 0.
	[ queue isEmpty ] whileFalse: [
		| entry side colour |
		entry := queue removeFirst.
		queued remove: entry.
		side := entry bitShift: -48.
		colour := entry bitAnd: (1 bitShift: 48) - 1.
		side = 0
			ifTrue: [ refinementUnits := refinementUnits + (self refineFrom: (nodes cellAt: colour) target: lines incidences: byNode targetSide: 1 queue: queue queued: queued meter: meter) ]
			ifFalse: [ refinementUnits := refinementUnits + (self refineFrom: (lines cellAt: colour) target: nodes incidences: byLine targetSide: 0 queue: queue queued: queued meter: meter) ] ].
	^ GtsV2LabellingComponent nodeCells: nodes ordered lineCells: lines ordered start: startUnits refinement: refinementUnits
]

{ #category : #refining }
GtsV2LabellingRefinement >> refineFrom: vertices target: target incidences: incidences targetSide: targetSide queue: queue queued: queued meter: meter [
	| units labels |
	units := 0.
	vertices do: [ :vertex | (incidences at: vertex) do: [ :label | units := units + label size ] ].
	meter debit: 'refine' units: units.
	labels := Dictionary new.
	vertices do: [ :vertex |
		(incidences at: vertex) keysAndValuesDo: [ :neighbour :label |
			| colour |
			colour := target colourOf: neighbour.
			(target cellAt: colour) size > 1 ifTrue: [
				((labels at: colour ifAbsentPut: [ Dictionary new ]) at: neighbour ifAbsentPut: [ OrderedCollection new ]) add: label ] ] ].
	(GtsV2LabellingOrder sorted: labels keys) do: [ :colour |
		| keys fragments omit |
		keys := Dictionary new.
		(labels at: colour) keysAndValuesDo: [ :vertex :list | keys at: vertex put: (GtsV2LabellingOrder sorted: list) ].
		self debitSplitOf: keys cellSize: (target cellAt: colour) size meter: meter.
		fragments := target split: colour keys: keys.
		fragments isEmpty ifFalse: [
			omit := nil.
			(queued includes: (targetSide bitShift: 48) + colour) ifFalse: [
				omit := (fragments inject: fragments first into: [ :best :fragment |
					(fragment second > best second or: [ fragment second = best second and: [ fragment first < best first ] ])
						ifTrue: [ fragment ] ifFalse: [ best ] ]) first ].
			fragments do: [ :fragment |
				| pair |
				pair := (targetSide bitShift: 48) + fragment first.
				(fragment first ~= omit and: [ (queued includes: pair) not ]) ifTrue: [
					queued add: pair.
					queue add: pair ] ] ] ].
	^ units
]

{ #category : #refining }
GtsV2LabellingRefinement >> debitSplitOf: keys cellSize: cellSize meter: meter [
	"The label sort, key allocation and key sort of one split (L1 8.6): all sizes are logical."
	| labelSort allocation keySizes bucket |
	labelSort := 0.
	allocation := 0.
	keySizes := 0.
	keys do: [ :key |
		| labelBlocks elements size |
		labelBlocks := 0.
		elements := 0.
		key do: [ :label |
			labelBlocks := labelBlocks + 2 + label size.
			elements := elements + label size ].
		labelSort := labelSort + ((GtsV2WorkBudget rounds: key size) * labelBlocks).
		size := 2 + key size + elements.
		allocation := allocation + size.
		keySizes := keySizes + size ].
	bucket := keys size < cellSize ifTrue: [ 1 ] ifFalse: [ 0 ].
	bucket = 1 ifTrue: [
		allocation := allocation + 2.
		keySizes := keySizes + 2 ].
	meter debit: 'label_sort' units: labelSort.
	meter debit: 'allocation_keys' units: allocation.
	meter debit: 'key_sort' units: (GtsV2WorkBudget rounds: keys size + bucket) * keySizes
]

{ #category : #individualizing }
GtsV2LabellingRefinement >> individualize: component fixed: fixed vertex: vertex meter: meter [
	"Split one node from its stable cell and refine the resulting partitions."
	| nodes lines queued incidences |
	nodes := GtsV2LabellingPartition copyOfCells: component nodeCells.
	queued := nodes individualize: vertex.
	lines := GtsV2LabellingPartition copyOfCells: component lineCells.
	incidences := self incidencesOf: component lineVertices fixed: fixed.
	^ self refineNodes: nodes lines: lines byNode: incidences first byLine: incidences second queue: (Heap new add: queued; yourself) startUnits: 0 meter: meter
]

{ #category : #inheriting }
GtsV2LabellingRefinement >> inheritComponentsOf: parent fixed: fixed [
	"Restrict the parent's stable cells to its remaining free components."
	| incidences nodeOrder lineOrder |
	incidences := self incidencesOf: parent lineVertices fixed: fixed.
	nodeOrder := Dictionary new.
	parent nodeCells doWithIndex: [ :cell :index | cell do: [ :node | nodeOrder at: node put: index ] ].
	lineOrder := Dictionary new.
	parent lineCells doWithIndex: [ :cell :index | cell do: [ :line | lineOrder at: line put: index ] ].
	^ (self componentsOfByNode: incidences first byLine: incidences second) collect: [ :pair |
		GtsV2LabellingComponent
			nodeCells: (self restrict: pair first order: nodeOrder)
			lineCells: (self restrict: pair second order: lineOrder)
			start: 0 refinement: 0 ]
]

{ #category : #inheriting }
GtsV2LabellingRefinement >> restrict: vertices order: order [
	| groups |
	groups := Dictionary new.
	vertices do: [ :vertex | (groups at: (order at: vertex) ifAbsentPut: [ Set new ]) add: vertex ].
	^ (GtsV2LabellingOrder sorted: groups keys) collect: [ :index | groups at: index ]
]
