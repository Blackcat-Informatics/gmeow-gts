"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalRows,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2CanonicalRows class >> rowsPerFrame [
	^ 1 bitShift: 20
]

{ #category : #rows }
GtsV2CanonicalRows class >> typeOf: row [
	"The frame type of a row { #quad. s. p. o. g }, { #reifierBinding. r. t. g }, { #annotation. r. p. o. g. count } or { #graph. g }."
	^ row first caseOf: { [ #quad ] -> [ 2 ]. [ #reifierBinding ] -> [ 3 ]. [ #annotation ] -> [ 4 ] } otherwise: [ 5 ]
]

{ #category : #rows }
GtsV2CanonicalRows class >> graphOf: row [
	^ row first = #graph ifTrue: [ nil ] ifFalse: [ row at: row size - (row first = #annotation ifTrue: [ 1 ] ifFalse: [ 0 ]) ]
]

{ #category : #rows }
GtsV2CanonicalRows class >> columnsOf: row [
	"The columns of the payload in the order of P3 3: predicate, object and subject of a quad; reifier and triple; reifier, predicate, object and count of an annotation; the graph of an empty graph."
	row first = #quad ifTrue: [ ^ { row third. row fourth. row second } ].
	row first = #reifierBinding ifTrue: [ ^ { row second. row third } ].
	row first = #annotation ifTrue: [ ^ { row second. row third. row fourth. row sixth } ].
	^ { row second }
]

{ #category : #rows }
GtsV2CanonicalRows class >> keyOf: row [
	"The sort key within the frame type: the graph (-1 for none) and the columns without an annotation count."
	| columns |
	columns := self columnsOf: row.
	row first = #graph ifTrue: [ ^ columns ].
	row first = #annotation ifTrue: [ columns := columns allButLast ].
	^ { (self graphOf: row) ifNil: [ -1 ] }, columns
]

{ #category : #rows }
GtsV2CanonicalRows class >> sorted: rows [
	"The rows by frame type and key."
	| keyed |
	keyed := rows collect: [ :row | { (self typeOf: row). (self keyOf: row). row } ].
	^ (keyed asArray sort: [ :left :right |
		left first = right first
			ifTrue: [ (GtsV2LabellingOrder compare: left second with: right second) <= 0 ]
			ifFalse: [ left first < right first ] ]) collect: [ :each | each third ]
]

{ #category : #encoding }
GtsV2CanonicalRows class >> framesOf: sortedRows [
	"The row frames of rows already in canonical order, as { type. content. payload }: one frame per type and at most rowsPerFrame rows (P3 11.2)."
	| frames position |
	frames := OrderedCollection new.
	position := 1.
	[ position <= sortedRows size ] whileTrue: [
		| type last end |
		type := self typeOf: (sortedRows at: position).
		last := position.
		[ last < sortedRows size and: [ (self typeOf: (sortedRows at: last + 1)) = type ] ] whileTrue: [ last := last + 1 ].
		position to: last by: self rowsPerFrame do: [ :start |
			end := (start + self rowsPerFrame - 1) min: last.
			frames add: (self frameOf: type rows: (sortedRows copyFrom: start to: end)) ].
		position := last + 1 ].
	^ frames
]

{ #category : #encoding }
GtsV2CanonicalRows class >> frameOf: type rows: rows [
	| columns graphs payload |
	columns := (1 to: (self columnsOf: rows first) size) collect: [ :index |
		rows collect: [ :row | (self columnsOf: row) at: index ] ].
	type = 5 ifTrue: [ ^ { 5. { rows size }. GtsCborWriter encode: { (self deltas: columns first) }. rows } ].
	graphs := (self runsOf: (rows collect: [ :row | self graphOf: row ])) collect: [ :run |
		{ (run first ifNil: [ #(1) ] ifNotNil: [ :graph | { 2. graph } ]). run second } ].
	payload := OrderedCollection with: graphs.
	type = 2 ifTrue: [
		payload add: (self runsOf: columns first).
		columns := columns allButFirst ].
	columns do: [ :column | payload add: (self deltas: column) ].
	^ { type. { 1. rows size }. GtsCborWriter encode: payload asArray. rows }
]

{ #category : #encoding }
GtsV2CanonicalRows class >> deltas: values [
	| previous |
	previous := 0.
	^ (values collect: [ :value | | delta | delta := value - previous. previous := value. delta ]) asArray
]

{ #category : #encoding }
GtsV2CanonicalRows class >> runsOf: values [
	"{ value. count } for each run of equal values."
	| runs |
	runs := OrderedCollection new.
	values do: [ :value |
		(runs isNotEmpty and: [ runs last first = value ])
			ifTrue: [ runs last at: 2 put: runs last second + 1 ]
			ifFalse: [ runs add: { value. 1 } ] ].
	^ runs asArray
]
