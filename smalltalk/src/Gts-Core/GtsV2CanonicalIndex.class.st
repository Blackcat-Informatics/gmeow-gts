"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalIndex,
	#superclass : #Object,
	#instVars : [ 'position', 'typeRuns', 'graphs', 'ranges', 'lastRange', 'predicates', 'members' ],
	#category : #'Gts-Core'
}

{ #category : #initialization }
GtsV2CanonicalIndex >> initialize [
	super initialize.
	position := 0.
	typeRuns := OrderedCollection new.
	graphs := Dictionary new.
	lastRange := Dictionary new.
	predicates := Dictionary new.
	members := OrderedCollection new
]

{ #category : #adding }
GtsV2CanonicalIndex >> add: frame [
	"Observe a frame { type. content. payload. meta } of the writer: meta holds the rows of a row frame and the { kind. digest } of the members of a pack."
	| type meta |
	type := frame first.
	meta := frame size >= 4 ifTrue: [ frame fourth ].
	(type between: 2 and: 5) ifTrue: [ self addRows: meta type: type ].
	type = 13 ifTrue: [
		meta doWithIndex: [ :member :index |
			member first <= 2 ifTrue: [ members add: { member second. position. index - 1 } ] ] ].
	self recordType: type
]

{ #category : #private }
GtsV2CanonicalIndex >> recordType: type [
	(typeRuns isNotEmpty and: [ typeRuns last first = type ])
		ifTrue: [ typeRuns last at: 2 put: typeRuns last second + 1 ]
		ifFalse: [ typeRuns add: { type. 1 } ].
	position := position + 1
]

{ #category : #private }
GtsV2CanonicalIndex >> addRows: rows type: type [
	self addRows: rows type: type graphBy: [ :row | self graphOf: row ].
	type = 2 ifTrue: [ rows do: [ :row | predicates at: row third put: (predicates at: row third ifAbsent: [ 0 ]) + 1 ] ]
]

{ #category : #private }
GtsV2CanonicalIndex >> addRows: rows type: type graphBy: graphOf [
	| firstRow start |
	rows isEmpty ifTrue: [ ^ self ].
	start := 1.
	firstRow := 0.
	[ start <= rows size ] whileTrue: [
		| graph last count |
		graph := graphOf value: (rows at: start).
		last := start.
		[ last < rows size and: [ (graphOf value: (rows at: last + 1)) = graph ] ] whileTrue: [ last := last + 1 ].
		count := last - start + 1.
		(lastRange at: type ifAbsent: [ nil ])
			ifNotNil: [ :range | range first = graph ifTrue: [ range at: 5 put: range fifth + count ] ifFalse: [ self newRange: graph type: type row: firstRow count: count ] ]
			ifNil: [ self newRange: graph type: type row: firstRow count: count ].
		firstRow := firstRow + count.
		start := last + 1 ]
]

{ #category : #adding }
GtsV2CanonicalIndex >> addType: type content: encoded payload: bytes [
	"Count the ordinary frames and the two directories that a structural index claims."
	| field |
	field := GtsV2Field walker: (GtsV2CborWalker on: encoded) from: 1 to: encoded size + 1.
	(type between: 2 and: 5) ifTrue: [
		| columns |
		columns := GtsV2RdfRows decodeType: type content: field bytes: bytes refusedAt: nil registry: 3 reader: 3.
		self addRows: columns first type: type graphBy: [ :graph | graph ] ].
	type = 13 ifTrue: [
		| pack |
		pack := GtsV2Pack read: field bytes: bytes.
		pack membersDo: [ :kind :content :start :size :index |
			kind <= 9 ifTrue: [
				members add: { (GtsV2RdfColumns body: content list next size: 32). position. index } ] ] ].
	self recordType: type
]

{ #category : #private }
GtsV2CanonicalIndex >> graphOf: row [
	"The graph a row is counted under: an empty graph row counts under the graph it names."
	^ row first = #graph ifTrue: [ row second ] ifFalse: [ GtsV2CanonicalRows graphOf: row ]
]

{ #category : #private }
GtsV2CanonicalIndex >> newRange: graph type: type row: firstRow count: count [
	"A range is { graph. type. first frame. first row. count } kept as { graph. { type. frame. row. count } } by graph."
	| entry |
	entry := { graph. type. position. firstRow. count }.
	(graphs at: graph ifAbsentPut: [ OrderedCollection new ]) add: entry.
	lastRange at: type put: entry
]

{ #category : #payload }
GtsV2CanonicalIndex >> payloadStatistics: statistics root: root digest: digest [
	"The index payload (P5): type runs, graph directory, statistics { lines. records. blanks }, root, content digest option and the pack members."
	| claims |
	claims := self structuralClaims: root.
	^ GtsCborWriter encode: {
		claims first. claims second.
		{ statistics first. statistics second. statistics third.
			((predicates keys asSortedCollection) collect: [ :id | { id. predicates at: id } ]) asArray }.
		claims third.
		(digest ifNil: [ #(1) ] ifNotNil: [ { 2. digest } ]).
		claims fourth }
]

{ #category : #payload }
GtsV2CanonicalIndex >> structuralClaims: root [
	| directory |
	directory := (graphs keys asSortedCollection: [ :a :b | (a ifNil: [ -1 ]) <= (b ifNil: [ -1 ]) ]) collect: [ :graph |
		{ (graph ifNil: [ #(1) ] ifNotNil: [ { 2. graph } ]).
			((graphs at: graph) collect: [ :entry | { entry second. entry third. entry fourth. entry fifth } ]) asArray } ].
	^ {
		(typeRuns collect: [ :run | { run first. run second } ]) asArray.
		directory asArray.
		root.
		((members asArray) sort: [ :a :b |
			| order |
			order := GtsCose compareBytes: a first with: b first.
			order = 0 ifTrue: [ a second = b second ifTrue: [ a third <= b third ] ifFalse: [ a second < b second ] ] ifFalse: [ order < 0 ] ]) }
]
