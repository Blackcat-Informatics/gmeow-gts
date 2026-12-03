"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingInput,
	#superclass : #Object,
	#instVars : [ 'terms', 'sizes', 'lines', 'nodeSources', 'constants', 'blanks', 'shapes', 'lineNodes' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingInput class >> terms: termArray lines: lineArray [
	"The typed input of L1. A term is { #iri. bytes }, { #literal. lexical. datatype. language or nil. direction or nil }, { #blank. source } or { #triple. subject. predicate. object } with the components as indices into the terms. A line is { kind. terms. graph or nil. count or nil. payload or nil } with the kind 16r40 to 16r44. Blank nodes are known by their rank in the order of their source bytes."
	^ self new setTerms: termArray lines: lineArray
]

{ #category : #constants }
GtsV2LabellingInput class >> maxUint [
	^ 18446744073709551615
]

{ #category : #initialization }
GtsV2LabellingInput >> setTerms: termArray lines: lineArray [
	| seen empty named totalLength totalOccurrences graphConflicts widths |
	terms := termArray.
	sizes := self measureTerms.
	lines := lineArray.
	seen := Set new.
	empty := Set new.
	named := Set new.
	widths := Set new.
	totalLength := 0.
	totalOccurrences := 0.
	shapes := lineArray collect: [ :line | self shapeOf: line ].
	lineArray with: shapes do: [ :line :shape |
		| identity |
		(line at: 4) ifNotNil: [ :count |
			count < 1 ifTrue: [ GtsV2LabellingRefused kind: 'input' reason: 'count' signal ].
			count > self class maxUint ifTrue: [ widths add: 'count' ] ].
		identity := { line first. line second. line third. line fifth }.
		(seen includes: identity) ifTrue: [ (GtsV2LabellingRefused kind: 'input' reason: 'repeated') signal ].
		seen add: identity.
		line first = 16r43
			ifTrue: [ empty add: line second first ]
			ifFalse: [ line third ifNotNil: [ :graph | named add: graph ] ].
		shape first + (8 * shape second) > self class maxUint ifTrue: [ widths add: 'length' ].
		shape second > 0 ifTrue: [ totalLength := totalLength + shape first ].
		totalOccurrences := totalOccurrences + shape second ].
	graphConflicts := empty select: [ :graph | named includes: graph ].
	graphConflicts isEmpty ifFalse: [
		(GtsV2LabellingRefused kind: 'graph' reason: ((terms at: graphConflicts anyOne) first asString)) signal ].
	totalOccurrences > self class maxUint ifTrue: [ widths add: 'occurrences' ].
	totalLength > self class maxUint ifTrue: [ widths add: 'length' ].
	#( 'occurrences' 'length' 'count' ) do: [ :width |
		(widths includes: width) ifTrue: [ (GtsV2LabellingRefused kind: 'width' reason: width) signal ] ].
	self rankNodes.
	self compileLines.
	^ self
]

{ #category : #private }
GtsV2LabellingInput >> measureTerms [
	"The logical size of each term as { length. blank occurrences }."
	sizes := Array new: terms size.
	terms doWithIndex: [ :term :index | sizes at: index put: (self sizeOf: term) ].
	^ sizes
]

{ #category : #private }
GtsV2LabellingInput >> sizeOf: term [
	| kind limit |
	kind := term first.
	kind = #iri ifTrue: [ ^ { 9 + term second size. 0 } ].
	kind = #literal ifTrue: [
		^ { 19 + term second size + term third size
				+ (term fourth ifNil: [ 0 ] ifNotNil: [ :language | 8 + language size ])
				+ (term fifth ifNil: [ 0 ] ifNotNil: [ 1 ]). 0 } ].
	kind = #blank ifTrue: [ ^ { 1. 1 } ].
	limit := self class maxUint + 1.
	^ { limit min: 1 + (term allButFirst inject: 0 into: [ :sum :ref | sum + (sizes at: ref) first ]).
		limit min: (term allButFirst inject: 0 into: [ :sum :ref | sum + (sizes at: ref) second ]) }
]

{ #category : #private }
GtsV2LabellingInput >> shapeOf: line [
	"The all-free encoding length and number of blank occurrences of a line."
	| kind length occurrences refs |
	kind := line first.
	length := line fifth
		ifNotNil: [ :payload | 17 + payload size ]
		ifNil: [ 1 + (line fourth ifNil: [ 0 ] ifNotNil: [ 8 ]) + ((kind between: 16r40 and: 16r42) ifTrue: [ 1 ] ifFalse: [ 0 ]) ].
	occurrences := 0.
	refs := line third ifNil: [ line second ] ifNotNil: [ :graph | line second copyWith: graph ].
	refs do: [ :ref |
		length := length + (sizes at: ref) first.
		occurrences := occurrences + (sizes at: ref) second ].
	^ { length. occurrences }
]

{ #category : #private }
GtsV2LabellingInput >> collectBlanks: ref into: aSet [
	| term |
	(sizes at: ref) second = 0 ifTrue: [ ^ self ].
	term := terms at: ref.
	term first = #blank ifTrue: [ aSet add: term second ].
	term first = #triple ifTrue: [ term allButFirst do: [ :child | self collectBlanks: child into: aSet ] ]
]

{ #category : #private }
GtsV2LabellingInput >> rankNodes [
	| sources |
	sources := Set new.
	lines do: [ :line |
		line second do: [ :ref | self collectBlanks: ref into: sources ].
		line third ifNotNil: [ :graph | self collectBlanks: graph into: sources ] ].
	nodeSources := GtsV2LabellingOrder sorted: sources
]

{ #category : #private }
GtsV2LabellingInput >> compileLines [
	"Each line becomes the constant chunks of its encoding and the blank occurrences between them, so that a mask is the chunks interleaved with the encoded blanks."
	| ranks |
	ranks := Dictionary new.
	nodeSources doWithIndex: [ :source :rank | ranks at: source put: rank ].
	constants := Array new: lines size.
	blanks := Array new: lines size.
	lineNodes := Array new: lines size.
	lines doWithIndex: [ :line :index |
		| stream chunks occurrences kind |
		stream := WriteStream on: (ByteArray new: 64).
		chunks := OrderedCollection new.
		occurrences := OrderedCollection new.
		kind := line first.
		stream nextPut: kind.
		(line fourth) ifNotNil: [ :count | stream nextPutAll: (GtsV2LabellingOrder uint64: count) ].
		(line fifth) ifNotNil: [ :payload |
			stream nextPutAll: (GtsV2LabellingOrder uint64: payload size).
			stream nextPutAll: payload.
			stream nextPutAll: (GtsV2LabellingOrder uint64: line second size) ].
		line second do: [ :ref | self encode: ref on: stream chunks: chunks occurrences: occurrences ranks: ranks ].
		(kind between: 16r40 and: 16r42) ifTrue: [
			line third
				ifNil: [ stream nextPut: 16r20 ]
				ifNotNil: [ :graph |
					stream nextPut: 16r21.
					self encode: graph on: stream chunks: chunks occurrences: occurrences ranks: ranks ] ].
		chunks add: stream contents.
		constants at: index put: chunks asArray.
		blanks at: index put: occurrences asArray.
		lineNodes at: index put: occurrences asSet ]
]

{ #category : #private }
GtsV2LabellingInput >> encode: ref on: stream chunks: chunks occurrences: occurrences ranks: ranks [
	| term kind |
	term := terms at: ref.
	kind := term first.
	kind = #iri ifTrue: [
		stream nextPut: 1.
		stream nextPutAll: (GtsV2LabellingOrder uint64: term second size).
		stream nextPutAll: term second.
		^ self ].
	kind = #literal ifTrue: [
		stream nextPut: 2.
		stream nextPutAll: (GtsV2LabellingOrder uint64: term second size).
		stream nextPutAll: term second.
		stream nextPutAll: (GtsV2LabellingOrder uint64: term third size).
		stream nextPutAll: term third.
		term fourth
			ifNil: [ stream nextPut: 16r20 ]
			ifNotNil: [ :language |
				stream nextPut: 16r21.
				stream nextPutAll: (GtsV2LabellingOrder uint64: language size).
				stream nextPutAll: language ].
		term fifth
			ifNil: [ stream nextPut: 16r20 ]
			ifNotNil: [ :direction |
				stream nextPut: 16r21.
				stream nextPut: (direction = 'ltr' ifTrue: [ 16r30 ] ifFalse: [ 16r31 ]) ].
		^ self ].
	kind = #triple ifTrue: [
		stream nextPut: 3.
		term allButFirst do: [ :child | self encode: child on: stream chunks: chunks occurrences: occurrences ranks: ranks ].
		^ self ].
	chunks add: stream contents.
	stream resetContents.
	occurrences add: (ranks at: term second)
]

{ #category : #accessing }
GtsV2LabellingInput >> size [
	^ lines size
]

{ #category : #accessing }
GtsV2LabellingInput >> nodeSources [
	"The source identifiers of the blank nodes in byte order; a node is its 1-based index here."
	^ nodeSources
]

{ #category : #accessing }
GtsV2LabellingInput >> lineNodes [
	"The set of nodes of each line, by line index."
	^ lineNodes
]

{ #category : #accessing }
GtsV2LabellingInput >> freeShapeOf: index [
	"The all-free encoding length and number of blank occurrences of a line."
	^ shapes at: index
]

{ #category : #accessing }
GtsV2LabellingInput >> incidencesOf: index fixed: fixed [
	"The numbers of the free occurrences of each node of a line, in slot and term order."
	| labels number |
	labels := Dictionary new.
	number := 0.
	(blanks at: index) do: [ :node |
		(fixed includesKey: node) ifFalse: [
			(labels at: node ifAbsentPut: [ OrderedCollection new ]) add: number.
			number := number + 1 ] ].
	labels keysAndValuesDo: [ :node :list | labels at: node put: list asArray ].
	^ labels
]

{ #category : #accessing }
GtsV2LabellingInput >> maskOf: index fixed: fixed overlay: overlay [
	"One line encoded with the free or fixed leaves of its blank nodes. A node of the overlay takes its position from it, then from the fixed positions."
	| chunks stream nodes |
	chunks := constants at: index.
	nodes := blanks at: index.
	stream := WriteStream on: (ByteArray new: (chunks inject: 0 into: [ :sum :chunk | sum + chunk size ]) + (nodes size * 9)).
	1 to: nodes size do: [ :number |
		| position |
		stream nextPutAll: (chunks at: number).
		position := overlay ifNotNil: [ overlay at: (nodes at: number) ifAbsent: [ nil ] ].
		position ifNil: [ position := fixed at: (nodes at: number) ifAbsent: [ nil ] ].
		position
			ifNil: [ stream nextPut: 4 ]
			ifNotNil: [
				stream nextPut: 5.
				stream nextPutAll: (GtsV2LabellingOrder uint64: position) ] ].
	stream nextPutAll: chunks last.
	^ stream contents
]

{ #category : #accessing }
GtsV2LabellingInput >> maskOf: index fixed: fixed [
	^ self maskOf: index fixed: fixed overlay: nil
]

{ #category : #accessing }
GtsV2LabellingInput >> sequenceDigestOf: positions [
	"The digest of the sequence of lines under a bijection from the nodes to their positions (L1 6.1)."
	| encodings stream |
	encodings := GtsV2LabellingOrder sorted: ((1 to: lines size) collect: [ :index | self maskOf: index fixed: positions ]).
	stream := WriteStream on: (ByteArray new: 1024).
	stream nextPutAll: (GtsV2LabellingOrder uint64: encodings size).
	encodings do: [ :encoding | stream nextPutAll: encoding ].
	^ GtsBlake3 deriveWith: 'nested-refinement-labelling 1 lines' bytes: stream contents
]
