"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ContainerState,
	#superclass : #Object,
	#instVars : [ 'fileGraph', 'folded', 'lines', 'entries', 'bindings', 'mapped' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2ContainerState class >> file: aFileGraph state: aLabellingFolded [
	"The fold of a graph state, with the terms of the fold of the file mapped into it (PF-container section 6, checks 15 to 17)."
	^ self new setFile: aFileGraph state: aLabellingFolded
]

{ #category : #initialization }
GtsV2ContainerState >> setFile: aFileGraph state: aLabellingFolded [
	fileGraph := aFileGraph.
	folded := aLabellingFolded.
	lines := folded graph lines asSet.
	entries := Dictionary new.
	folded blobEntries do: [ :entry | entries at: entry second put: entry ].
	bindings := folded records boundBindings asSet.
	mapped := Dictionary new
]

{ #category : #mapping }
GtsV2ContainerState >> ref: term [
	"The id of a term of the file in the state, or -1 when the state has none. A blank node is the node of the same segment ordinal and label (PF-container-13); a triple term is the triple of its mapped parts."
	^ mapped at: term ifAbsent: [
		| found |
		found := self lookup: term.
		mapped at: term put: found.
		found ]
]

{ #category : #mapping }
GtsV2ContainerState >> lookup: term [
	| key parts |
	key := fileGraph keyAt: term.
	key first = #triple ifFalse: [ ^ (folded graph lookup: key) ifNil: [ -1 ] ].
	parts := key allButFirst collect: [ :part | self ref: part ].
	(parts includes: -1) ifTrue: [ ^ -1 ].
	^ (folded graph lookup: { #triple } , parts) ifNil: [ -1 ]
]

{ #category : #testing }
GtsV2ContainerState >> holds: line [
	"Whether a line of the file is a line of the fold of the state."
	| row |
	row := line collect: [ :slot | slot isInteger ifTrue: [ self ref: slot ] ifFalse: [ slot ] ].
	(row anySatisfy: [ :slot | slot = -1 ]) ifTrue: [ ^ false ].
	^ lines includes: row
]

{ #category : #testing }
GtsV2ContainerState >> hasBinding: aBinding [
	"Whether the state binds a resolved term to a referent, as { term. referent }."
	^ bindings includes: aBinding
]

{ #category : #accessing }
GtsV2ContainerState >> entryNamed: name [
	"The blob entry of a name { algorithm. digest } in the state, or nil."
	^ entries at: name ifAbsent: [ nil ]
]
