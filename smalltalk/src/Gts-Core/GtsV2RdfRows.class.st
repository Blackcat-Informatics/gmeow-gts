"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2RdfRows,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #decoding }
GtsV2RdfRows class >> readType: type content: content bytes: bytes into: fold [
	| columns graphs subjects predicates objects |
	columns := self decodeType: type content: content bytes: bytes.
	graphs := columns first.
	type = 5 ifTrue: [ graphs do: [ :name | fold node: name ]. ^ self ].
	subjects := columns second.
	predicates := columns third.
	objects := columns fourth.
	type = 4 ifTrue: [ self checkAnnotations: (columns first: 4) identity: [ :id | id ] ].
	1 to: subjects size do: [ :index |
		| subject object terms |
		subject := fold node: (subjects at: index).
		object := fold resolve: (objects at: index) kinds: (type = 3 ifTrue: [ #(triple) ]).
		terms := type = 3
			ifTrue: [ { subject. object } ]
			ifFalse: [ { subject. (fold resolve: (predicates at: index) kinds: #(iri)). object } ].
		fold addLine: type terms: terms graph: (graphs at: index) ]
]

{ #category : #private }
GtsV2RdfRows class >> readGraphName: body registry: registry reader: reader do: block [
	"The graph_name variant [tag, ...]: the tag is a graph_name_kind code, 1 default graph or 2 named."
	| size tag |
	size := body readHead: 4.
	size = 0 ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	tag := body readHead: 0.
	(tag between: 1 and: 2) ifFalse: [
		GtsV2UnknownContentCode signalCode: tag segment: registry reader: reader introduced: 0 ].
	tag = size ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	tag = 2 ifTrue: [ block value ]
]

{ #category : #decoding }
GtsV2RdfRows class >> decodeType: type content: content bytes: bytes [
	"The graph, subject, predicate and object columns of a row frame, with the counts of an annotation frame as a fifth column; the empty graph frame has the graph column only."
	^ self decodeColumns: type content: content bytes: bytes
]

{ #category : #decoding }
GtsV2RdfRows class >> decodeColumns: type content: content bytes: bytes [
	"The columns of a row frame, with the annotation counts as a fifth column of an annotation frame."
	^ self decodeColumns: type content: content bytes: bytes refusedAt: nil registry: 1 reader: 1
]

{ #category : #decoding }
GtsV2RdfRows class >> decodeType: type content: content bytes: bytes refusedAt: position [
	^ self decodeType: type content: content bytes: bytes refusedAt: position registry: 1 reader: 1
]

{ #category : #decoding }
GtsV2RdfRows class >> decodeType: type content: content bytes: bytes refusedAt: position registry: registry reader: reader [
	^ self decodeColumns: type content: content bytes: bytes refusedAt: position registry: registry reader: reader
]

{ #category : #decoding }
GtsV2RdfRows class >> decodeColumns: type content: content bytes: bytes refusedAt: position registry: registry reader: reader [
	"A nil position applies no nesting bound. Otherwise a read of the byte at that one-based position
	or a later byte signals a GtsV2FramingError with the reason nesting_depth, so a failure that the
	earlier bytes decide is signalled first. The order of the content record and the graph tag of a run
	are content codes of the segment's registry version, judged by P1 section 2.7 for the reader's version
	(see GtsV2UnknownContentCode class >> signalCode:segment:reader:introduced:)."
	| head count body graphs graphRuns subjects predicates predicateRuns objects counts order |
	head := content fields: (type = 5 ifTrue: [ 1 ] ifFalse: [ 2 ]).
	type ~= 5 ifTrue: [
		order := head next uint.
		(order between: 1 and: 2) ifFalse: [
			GtsV2UnknownContentCode signalCode: order segment: registry reader: reader introduced: 0 ] ].
	count := head next uint.
	count = 0 ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ].
	body := GtsV2PayloadCursor on: bytes refusedAt: position.
	body requireArray: (#(4 3 5 1) at: type - 1).
	type = 5 ifTrue: [
		graphs := self deltas: body minimum: 0.
		body requireEnd.
		GtsV2RdfColumns requireCount: count in: graphs.
		^ { graphs } ].
	graphRuns := self runs: body read: [
		| name |
		self readGraphName: body registry: registry reader: reader do: [ name := body readHead: 0 ].
		name ].
	type = 2
		ifTrue: [
			predicateRuns := self runs: body read: [ body readHead: 0 ].
			objects := self deltas: body minimum: 0.
			subjects := self deltas: body minimum: 0 ]
		ifFalse: [
			subjects := self deltas: body minimum: 0.
			type = 4 ifTrue: [ predicates := self deltas: body minimum: 0 ].
			objects := self deltas: body minimum: 0.
			type = 4 ifTrue: [ counts := self deltas: body minimum: 1 ] ].
	body requireEnd.
	self requireCount: count inRuns: graphRuns.
	type = 2
		ifTrue: [
			GtsV2RdfColumns requireCount: count in: objects.
			GtsV2RdfColumns requireCount: count in: subjects.
			self requireCount: count inRuns: predicateRuns.
			predicates := self expand: predicateRuns count: count ]
		ifFalse: [
			GtsV2RdfColumns requireCount: count in: subjects.
			type = 4 ifTrue: [ GtsV2RdfColumns requireCount: count in: predicates ].
			GtsV2RdfColumns requireCount: count in: objects.
			type = 4 ifTrue: [ GtsV2RdfColumns requireCount: count in: counts ] ].
	graphs := self expand: graphRuns count: count.
	^ type = 4
		ifTrue: [ { graphs. subjects. predicates. objects. counts } ]
		ifFalse: [ { graphs. subjects. predicates. objects } ]
]

{ #category : #validation }
GtsV2RdfRows class >> checkAnnotations: columns identity: key [
	| seen |
	seen := Set new.
	1 to: columns first size do: [ :index |
		| row |
		row := columns collect: [ :column | (column at: index) ifNotNil: [ :id | key value: id ] ].
		(seen includes: row) ifTrue: [ GtsV2EnvelopeError signal: 'unordered_or_repeated' ].
		seen add: row ]
]

{ #category : #private }
GtsV2RdfRows class >> runs: cursor read: aBlock [
	| result |
	result := OrderedCollection new.
	(cursor readHead: 4) timesRepeat: [
		| key length |
		cursor requireArray: 2.
		key := aBlock value.
		length := cursor readHead: 0.
		length = 0 ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ].
		(result isNotEmpty and: [ key = result last first ]) ifTrue: [
			GtsV2EnvelopeError signal: 'not_deterministic' ].
		result add: { key. length } ].
	^ result
]

{ #category : #private }
GtsV2RdfRows class >> deltas: cursor minimum: minimum [
	| values current |
	values := OrderedCollection new.
	current := 0.
	(cursor readHead: 4) timesRepeat: [
		current := current + cursor readInteger.
		(current between: minimum and: 18446744073709551615) ifFalse: [
			GtsV2EnvelopeError signal: 'out_of_range' ].
		values add: current ].
	^ values
]

{ #category : #private }
GtsV2RdfRows class >> requireCount: count inRuns: runs [
	(runs inject: 0 into: [ :sum :run | sum + run second ]) = count ifFalse: [
		GtsV2EnvelopeError signal: 'inconsistent_counts' ]
]

{ #category : #private }
GtsV2RdfRows class >> expand: runs count: count [
	| result index |
	result := Array new: count.
	index := 1.
	runs do: [ :run |
		run second timesRepeat: [
			result at: index put: run first.
			index := index + 1 ] ].
	^ result
]
