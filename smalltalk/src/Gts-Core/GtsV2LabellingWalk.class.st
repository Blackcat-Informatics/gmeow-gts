"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingWalk,
	#superclass : #Object,
	#instVars : [ 'search', 'meter', 'twins' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingWalk class >> search: aSearch meter: aMeter [
	"The sequential L1 walk of one top component, debited item by item; it runs with the limit of 2^64 - 1, so no limit refusal arises."
	^ self new setSearch: aSearch meter: aMeter
]

{ #category : #initialization }
GtsV2LabellingWalk >> setSearch: aSearch meter: aMeter [
	search := aSearch.
	meter := aMeter.
	twins := GtsV2LabellingTwinClasses new
]

{ #category : #running }
GtsV2LabellingWalk >> run [
	"The call of the top component as { call. maps }."
	^ self call: search top
]

{ #category : #running }
GtsV2LabellingWalk >> call: component [
	| fixed smallest result |
	fixed := component singletons.
	smallest := component smallestSource.
	fixed isEmpty ifFalse: [
		result := self fix: component fixed: fixed smallest: smallest refinement: 0 best: nil firstTarget: #().
		^ result ].
	^ self branch: component target: (GtsV2LabellingOrder sorted: component nodeCells first) smallest: smallest
]

{ #category : #running }
GtsV2LabellingWalk >> branch: component target: target smallest: smallest [
	| free targetNodes witnessLimit witnesses known orbits best tied roots attaining |
	free := Set new.
	component nodeCells do: [ :cell | free addAll: cell ].
	targetNodes := target asSet.
	witnessLimit := ((1 bitShift: 22) // free size) max: 8.
	witnesses := OrderedCollection new.
	known := OrderedCollection new.
	orbits := GtsV2LabellingTwinClasses new.
	best := nil.
	tied := OrderedCollection new.
	target do: [ :vertex |
		(orbits representative: vertex) = vertex ifTrue: [
			| child result previous |
			child := search refinement individualize: component fixed: search positions vertex: vertex meter: meter.
			result := self fix: child fixed: child singletons smallest: smallest refinement: child refinementUnits
				best: (best ifNotNil: [ best first ])
				firstTarget: (vertex = target first ifTrue: [ target ] ifFalse: [ #() ]).
			result ifNotNil: [
				meter debit: 'search_witnesses' units: witnesses size * (1 + (GtsV2WorkBudget blocks: result first weight)).
				previous := witnesses detect: [ :witness | (witness compareCertificate: result first) = 0 ] ifNone: [ nil ].
				previous
					ifNotNil: [
									meter debit: 'map_check' units: (search lineUnitsOf: component). self addMaps: { self alignFrom: previous to: result first } free: free target: targetNodes orbits: orbits known: known ]
					ifNil: [ witnesses size < witnessLimit ifTrue: [ witnesses add: result first ] ].
				self inheritMaps: result second free: free target: targetNodes orbits: orbits known: known.
				self mergeTwins: target into: orbits.
				best isNil
					ifTrue: [ best := result. tied := OrderedCollection with: vertex ]
					ifFalse: [
						| order |
						order := result first compareCertificate: best first.
						order < 0 ifTrue: [ best := result. tied := OrderedCollection with: vertex ].
						order = 0 ifTrue: [ tied add: vertex ] ] ] ] ].
	roots := (tied collect: [ :vertex | orbits representative: vertex ]) asSet.
	attaining := (target count: [ :vertex | roots includes: (orbits representative: vertex) ]).
	^ { best first withTarget: target size attaining: attaining. known asArray }
]

{ #category : #running }
GtsV2LabellingWalk >> fix: component fixed: fixed smallest: smallest refinement: refinementUnits best: bestCall firstTarget: firstTarget [
	"The call of a fixing as { call. maps }, or nil when its certificate prefix exceeds the best so far."
	^ search positioned: fixed do: [
		| free entries fixUnits remainder nested results weight call |
		free := search debitFixing: component fixed: fixed meter: meter.
		entries := search entriesOf: component fixed: fixed.
		fixUnits := entries second.
		entries := entries first.
		(bestCall notNil and: [ (GtsV2LabellingOrder compare: { fixed size. entries } with: bestCall prefix) > 0 ])
			ifTrue: [ nil ]
			ifFalse: [
				free > 0 ifTrue: [ meter debit: 'split_remainder' units: free ].
				remainder := search nest: component.
				fixUnits := fixUnits + remainder second.
				firstTarget isEmpty ifFalse: [ self testTwins: firstTarget ].
				results := OrderedCollection new.
				remainder first do: [ :child | results add: (self call: child) ].
				weight := search debitCompletion: component entries: entries nested: (results collect: [ :each | each first ]) meter: meter.
				results := GtsV2LabellingOrder sorted: results by: [ :a :b | a first compareNested: b first ].
				call := GtsV2LabellingCall fixed: fixed entries: entries nested: (results collect: [ :each | each first ])
					smallest: smallest refinement: refinementUnits fix: fixUnits weight: weight.
				{ call. self carried: results component: component } ] ]
]

{ #category : #running }
GtsV2LabellingWalk >> testTwins: target [
	| first index |
	first := target first.
	index := search permutationIndex.
	2 to: target size do: [ :position |
		| vertex |
		vertex := target at: position.
		(twins representative: first) = (twins representative: vertex) ifFalse: [
			meter debit: 'twin_test' units: (index chargeOf: first and: vertex).
			(index transposes: first and: vertex) ifTrue: [ twins join: first with: vertex ] ] ]
]

{ #category : #running }
GtsV2LabellingWalk >> mergeTwins: target into: orbits [
	| representatives |
	representatives := Dictionary new.
	target do: [ :vertex |
		| root |
		root := twins representative: vertex.
		orbits join: (representatives at: root ifAbsentPut: [ vertex ]) with: vertex ]
]

{ #category : #maps }
GtsV2LabellingWalk >> alignFrom: first to: second [
	"Map the nodes of one certificate to the other's nodes at equal positions."
	| map left right |
	map := Dictionary new.
	left := first orderedNodes.
	right := second orderedNodes.
	left size = right size ifFalse: [ Error signal: 'certificates of different size cannot be aligned' ].
	1 to: left size do: [ :index |
		(left at: index) = (right at: index) ifFalse: [ map at: (left at: index) put: (right at: index) ] ].
	^ map
]

{ #category : #maps }
GtsV2LabellingWalk >> carried: results component: component [
	"The maps carried up from the nested calls, with the exchange of each consecutive pair of equal nested certificates. The check of an exchange map is debited once, by the completion of the call (L1 8.6 item 11); the check itself charges nothing here, and the maps that the nested calls carry are not checked again."
	| maps |
	maps := OrderedCollection new.
	results do: [ :item | maps addAll: item second ].
	1 to: results size - 1 do: [ :index |
		| left right |
		left := (results at: index) first.
		right := (results at: index + 1) first.
		(left compareCertificate: right) = 0 ifTrue: [
			| exchange moved |
			exchange := self alignFrom: left to: right.
			moved := exchange copy.
			exchange keysAndValuesDo: [ :node :image | moved at: image put: node ].
			(search permutationIndex preserves: moved) ifTrue: [ maps add: moved ] ] ].
	^ maps asArray
]

{ #category : #maps }
GtsV2LabellingWalk >> joinMap: moved target: target orbits: orbits known: known [
	moved keysAndValuesDo: [ :node :image |
		(target includes: node) ifTrue: [ orbits join: node with: image ] ].
	known add: moved
]

{ #category : #maps }
GtsV2LabellingWalk >> addMaps: maps free: free target: target orbits: orbits known: known [
	"Check each map formed at this call and join the ones that pass; the caller has debited the check."
	| index |
	index := search permutationIndex.
	maps do: [ :moved |
		((moved keys allSatisfy: [ :node | free includes: node ]) and: [ index preserves: moved ])
			ifTrue: [ self joinMap: moved target: target orbits: orbits known: known ] ]
]

{ #category : #maps }
GtsV2LabellingWalk >> inheritMaps: maps free: free target: target orbits: orbits known: known [
	"Join the maps a completed child carries, without a second check: each was checked and debited when it was formed."
	maps do: [ :moved |
		(moved keys allSatisfy: [ :node | free includes: node ])
			ifTrue: [ self joinMap: moved target: target orbits: orbits known: known ] ]
]
