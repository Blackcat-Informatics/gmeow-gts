"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingComponent,
	#superclass : #Object,
	#instVars : [ 'nodeCells', 'lineCells', 'startUnits', 'refinementUnits' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingComponent class >> nodeCells: nodes lineCells: lines start: start refinement: refinement [
	"A stable partition of the nodes and of the lines of one incidence component, cells in colour order. The cells are never changed after this."
	^ self new setNodeCells: nodes lineCells: lines start: start refinement: refinement
]

{ #category : #initialization }
GtsV2LabellingComponent >> setNodeCells: nodes lineCells: lines start: start refinement: refinement [
	nodeCells := nodes.
	lineCells := lines.
	startUnits := start.
	refinementUnits := refinement.
	^ self
]

{ #category : #accessing }
GtsV2LabellingComponent >> nodeCells [
	^ nodeCells
]

{ #category : #accessing }
GtsV2LabellingComponent >> lineCells [
	^ lineCells
]

{ #category : #accessing }
GtsV2LabellingComponent >> startUnits [
	^ startUnits
]

{ #category : #accessing }
GtsV2LabellingComponent >> refinementUnits [
	^ refinementUnits
]

{ #category : #accessing }
GtsV2LabellingComponent >> smallestSource [
	"The least node; a node stands for its source identifier by its rank."
	^ (nodeCells collect: [ :cell | cell min ]) min
]

{ #category : #accessing }
GtsV2LabellingComponent >> singletons [
	"The nodes of the cells of one node, in colour order."
	^ (nodeCells select: [ :cell | cell size = 1 ]) collect: [ :cell | cell anyOne ]
]

{ #category : #accessing }
GtsV2LabellingComponent >> lineVertices [
	| lines |
	lines := OrderedCollection new.
	lineCells do: [ :cell | lines addAll: cell ].
	^ lines
]

{ #category : #accessing }
GtsV2LabellingComponent >> nodeCount [
	^ nodeCells inject: 0 into: [ :sum :cell | sum + cell size ]
]

{ #category : #accessing }
GtsV2LabellingComponent >> lineCount [
	^ lineCells inject: 0 into: [ :sum :cell | sum + cell size ]
]
