"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingPartition,
	#superclass : #Object,
	#instVars : [ 'cells', 'colours' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingPartition class >> groups: aCollectionOfSets [
	"The cells in order. A cell's colour is the number of vertices before it. The partition owns the sets."
	^ self new setGroups: aCollectionOfSets
]

{ #category : #'instance creation' }
GtsV2LabellingPartition class >> copyOfCells: aCollectionOfSets [
	^ self groups: (aCollectionOfSets collect: [ :cell | cell copy ])
]

{ #category : #initialization }
GtsV2LabellingPartition >> setGroups: groups [
	| colour |
	cells := Dictionary new.
	colours := Dictionary new.
	colour := 0.
	groups do: [ :group |
		cells at: colour put: group.
		group do: [ :vertex | colours at: vertex put: colour ].
		colour := colour + group size ].
	^ self
]

{ #category : #accessing }
GtsV2LabellingPartition >> cells [
	^ cells
]

{ #category : #accessing }
GtsV2LabellingPartition >> colourOf: vertex [
	^ colours at: vertex
]

{ #category : #accessing }
GtsV2LabellingPartition >> cellAt: colour [
	^ cells at: colour
]

{ #category : #individualizing }
GtsV2LabellingPartition >> individualize: vertex [
	"Split a vertex from its cell: the vertex takes the colour and the rest of the cell the next one. Answers the colour to queue."
	| colour cell |
	colour := colours at: vertex.
	cell := cells at: colour.
	cell size < 2 ifTrue: [ Error signal: 'individualization requires a non-singleton node cell' ].
	cell remove: vertex.
	cells at: colour put: (Set with: vertex).
	cells at: colour + 1 put: cell.
	cell do: [ :other | colours at: other put: colour + 1 ].
	^ cell size = 1 ifTrue: [ colour + 1 ] ifFalse: [ colour ]
]

{ #category : #splitting }
GtsV2LabellingPartition >> split: splitColour keys: keys [
	"Split the cell of the colour by the keys of the vertices that have an incidence to the splitter; the others keep the empty key. Answers the fragments as { colour. size } in order, or an empty array when the cell does not split."
	| source groups fragments original colour |
	colour := splitColour.
	source := cells at: colour.
	groups := Dictionary new.
	keys keysAndValuesDo: [ :vertex :key | (groups at: key ifAbsentPut: [ Set new ]) add: vertex ].
	(groups size = 1 and: [ keys size = source size ]) ifTrue: [ ^ #() ].
	keys size < source size ifTrue: [
		keys keysDo: [ :vertex | source remove: vertex ].
		groups at: #() put: source ].
	fragments := OrderedCollection new.
	original := colour.
	(GtsV2LabellingOrder sorted: groups keys) do: [ :key |
		| group |
		group := groups at: key.
		cells at: colour put: group.
		colour = original ifFalse: [ group do: [ :vertex | colours at: vertex put: colour ] ].
		fragments add: { colour. group size }.
		colour := colour + group size ].
	^ fragments
]

{ #category : #accessing }
GtsV2LabellingPartition >> ordered [
	"The cells in colour order."
	^ (cells keys asSortedCollection) asArray collect: [ :colour | cells at: colour ]
]
