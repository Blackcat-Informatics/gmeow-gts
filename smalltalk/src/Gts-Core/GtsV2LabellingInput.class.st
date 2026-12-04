"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingInput,
	#superclass : #Object,
	#instVars : [ 'terms', 'sizes', 'lines', 'sourceNames', 'nodeSources', 'sourceRanks', 'constants', 'blanks', 'shapes', 'lineNodes' ],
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
	constants := Array new: lines size.
	blanks := Array new: lines size withAll: #().
	lineNodes := Array new: lines size withAll: #().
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
GtsV2LabellingInput >> visitBlankTermsOf: line descendingWhen: visit [
	"Traverse blank-bearing term references. The visitor answers whether to descend into the children of a newly visited triple."
	| pending |
	pending := OrderedCollection withAll: line second.
	line third ifNotNil: [ :graph | pending add: graph ].
	[ pending isEmpty ] whileFalse: [
		| ref term |
		ref := pending removeLast.
		(sizes at: ref) second > 0 ifTrue: [
			term := terms at: ref.
			((visit value: ref value: term) and: [ term first = #triple ]) ifTrue: [
				pending add: term second; add: term third; add: term fourth ] ] ]
]

{ #category : #private }
GtsV2LabellingInput >> sourceNames [
	"Distinct reachable sources before their ranks are assigned."
	^ sourceNames ifNil: [
		| names seen |
		names := Set new.
		seen := Set new.
		self blankLinesDo: [ :index |
			self visitBlankTermsOf: (lines at: index) descendingWhen: [ :ref :term |
				(seen includes: ref) ifTrue: [ false ] ifFalse: [
					seen add: ref.
					term first = #blank ifTrue: [ names add: term second ].
					true ] ] ].
		sourceNames := names ]
]

{ #category : #private }
GtsV2LabellingInput >> blankLinesDo: aBlock [
	shapes doWithIndex: [ :shape :index | shape second > 0 ifTrue: [ aBlock value: index ] ]
]

{ #category : #private }
GtsV2LabellingInput >> rankAndSplitWith: meter [
	| names |
	names := self sourceNames.
	meter debit: 'source_id_rank' units: (GtsV2WorkBudget rounds: names size)
		* (names inject: 0 into: [ :sum :source | sum + 1 + (GtsV2WorkBudget blocks: source size) ]).
	self nodeSources.
	meter debit: 'split_input' units: names size + (shapes count: [ :shape | shape second > 0 ]).
	^ self topComponents
]

{ #category : #private }
GtsV2LabellingInput >> topComponents [
	"Join lines that reach the same blank-bearing term. Each term's children are visited once, regardless of its logical occurrence count."
	| classes owners sourceOwners groups components |
	self nodeSources isEmpty ifTrue: [ ^ #() ].
	classes := GtsV2LabellingTwinClasses new.
	owners := Dictionary new.
	sourceOwners := Dictionary new.
	self blankLinesDo: [ :index |
		self visitBlankTermsOf: (lines at: index) descendingWhen: [ :ref :term |
			(owners at: ref ifAbsent: [ nil ])
				ifNotNil: [ :owner | classes join: index with: owner. false ]
				ifNil: [
					owners at: ref put: index.
					term first = #blank ifTrue: [
						classes join: index with: (sourceOwners at: term second ifAbsentPut: [ index ]) ].
					true ] ] ].
	groups := Dictionary new.
	components := OrderedCollection new.
	self nodeSources doWithIndex: [ :name :rank |
		| root group |
		root := classes representative: (sourceOwners at: name).
		group := groups at: root ifAbsentPut: [ components add: { Set new. Set new } ].
		group first add: rank ].
	self blankLinesDo: [ :index | (groups at: (classes representative: index)) second add: index ].
	^ components
]

{ #category : #private }
GtsV2LabellingInput >> compileLine: index [
	| pieces nodes |
	((constants at: index) notNil or: [ (shapes at: index) second = 0 ]) ifTrue: [ ^ self ].
	sourceRanks ifNil: [
		sourceRanks := Dictionary new.
		self nodeSources doWithIndex: [ :source :rank | sourceRanks at: source put: rank ] ].
	pieces := self encodeLine: (lines at: index) ranks: sourceRanks.
	nodes := pieces select: [ :piece | piece isInteger ].
	constants at: index put: pieces.
	blanks at: index put: nodes.
	lineNodes at: index put: nodes asSet
]

{ #category : #private }
GtsV2LabellingInput >> encodeLine: line ranks: ranks [
	| stream kind |
	stream := GtsV2LabellingBytes new.
	kind := line first.
	stream nextPut: kind.
	line fourth ifNotNil: [ :count | stream nextPutAll: (GtsV2LabellingOrder uint64: count) ].
	line fifth ifNotNil: [ :payload |
		stream nextPutAll: (GtsV2LabellingOrder uint64: payload size).
		stream nextPutAll: payload.
		stream nextPutAll: (GtsV2LabellingOrder uint64: line second size) ].
	line second do: [ :ref | self encode: ref on: stream ranks: ranks ].
	(kind between: 16r40 and: 16r42) ifTrue: [
		line third
			ifNil: [ stream nextPut: 16r20 ]
			ifNotNil: [ :graph |
				stream nextPut: 16r21.
				self encode: graph on: stream ranks: ranks ] ].
	^ stream contents
]

{ #category : #private }
GtsV2LabellingInput >> encode: ref on: stream ranks: ranks [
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
		term allButFirst do: [ :child | self encode: child on: stream ranks: ranks ].
		^ self ].
	stream blank: (ranks at: term second)
]

{ #category : #accessing }
GtsV2LabellingInput >> size [
	^ lines size
]

{ #category : #accessing }
GtsV2LabellingInput >> nodeSources [
	"The source identifiers of the blank nodes in byte order; a node is its 1-based index here."
	^ nodeSources ifNil: [ nodeSources := GtsV2LabellingOrder sorted: self sourceNames ]
]

{ #category : #accessing }
GtsV2LabellingInput >> lineNodes [
	"The set of nodes of each line, by line index."
	self blankLinesDo: [ :index | self compileLine: index ].
	^ lineNodes
]

{ #category : #accessing }
GtsV2LabellingInput >> nodesOfLine: index [
	self compileLine: index.
	^ lineNodes at: index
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
	self compileLine: index.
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
	"The contiguous mask used as a refinement key or a component certificate."
	| pieces |
	pieces := self piecesOf: index fixed: fixed overlay: overlay.
	pieces size = 1 ifTrue: [ ^ pieces first ].
	^ ByteArray streamContents: [ :stream | pieces do: [ :piece | stream nextPutAll: piece ] ]
]

{ #category : #private }
GtsV2LabellingInput >> piecesOf: index fixed: fixed overlay: overlay [
	"Replace each blank rank with the bytes of its free or fixed leaf."
	| pieces |
	self compileLine: index.
	pieces := constants at: index.
	pieces ifNil: [ ^ self encodeLine: (lines at: index) ranks: nil ].
	^ pieces collect: [ :piece |
		piece isInteger
			ifFalse: [ piece ]
			ifTrue: [
				| position |
				position := overlay ifNotNil: [ overlay at: piece ifAbsent: [ nil ] ].
				position ifNil: [ position := fixed at: piece ifAbsent: [ nil ] ].
				position ifNil: [ #[4] ] ifNotNil: [ #[5] , (GtsV2LabellingOrder uint64: position) ] ] ]
]

{ #category : #accessing }
GtsV2LabellingInput >> maskOf: index fixed: fixed [
	^ self maskOf: index fixed: fixed overlay: nil
]

{ #category : #accessing }
GtsV2LabellingInput >> sequenceDigestOf: positions [
	"The digest of the sequence of lines under a bijection from the nodes to their positions (L1 6.1)."
	| encodings |
	encodings := (1 to: lines size) collect: [ :index | self piecesOf: index fixed: positions overlay: nil ].
	encodings sort: [ :left :right | (GtsV2LabellingBytes compare: left with: right) <= 0 ].
	^ GtsV2LabellingBytes digestOf: encodings
]
