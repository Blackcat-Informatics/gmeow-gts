"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingSearch,
	#superclass : #Object,
	#instVars : [ 'input', 'refinement', 'positions', 'top', 'twinClasses', 'twinIndex' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingSearch class >> input: anInput refinement: aRefinement top: aComponent [
	"The state of the search of one top component: the positions of the nodes fixed so far and its twin tests."
	^ self new setInput: anInput refinement: aRefinement top: aComponent
]

{ #category : #constants }
GtsV2LabellingSearch class >> certificateFixedSize [
	^ 24
]

{ #category : #constants }
GtsV2LabellingSearch class >> entryFixedSize [
	^ 8
]

{ #category : #initialization }
GtsV2LabellingSearch >> setInput: anInput refinement: aRefinement top: aComponent [
	input := anInput.
	refinement := aRefinement.
	top := aComponent.
	positions := Dictionary new.
	twinClasses := GtsV2LabellingTwinClasses new.
	^ self
]

{ #category : #accessing }
GtsV2LabellingSearch >> input [
	^ input
]

{ #category : #accessing }
GtsV2LabellingSearch >> refinement [
	^ refinement
]

{ #category : #accessing }
GtsV2LabellingSearch >> positions [
	^ positions
]

{ #category : #accessing }
GtsV2LabellingSearch >> top [
	^ top
]

{ #category : #accessing }
GtsV2LabellingSearch >> twinClasses [
	^ twinClasses
]

{ #category : #accessing }
GtsV2LabellingSearch >> permutationIndex [
	"Only the top component's lines define a twin test."
	^ twinIndex ifNil: [ twinIndex := GtsV2LabellingTwinIndex input: input lines: top lineVertices ]
]

{ #category : #positioning }
GtsV2LabellingSearch >> positioned: fixed do: aBlock [
	"Evaluate the block with the fixed nodes at the next positions."
	| start |
	start := positions size.
	fixed doWithIndex: [ :node :index | positions at: node put: start + index - 1 ].
	^ [ aBlock value ] ensure: [ fixed do: [ :node | positions removeKey: node ] ]
]

{ #category : #fixing }
GtsV2LabellingSearch >> plan: component fixed: fixed [
	"Size a fixing from the partition alone: { fix units. entry lengths. size of the free remainder }. The call stands inside positioned:do: for the fixed nodes."
	| removed units lengths free lineCount |
	removed := fixed asSet.
	units := fixed size.
	lengths := OrderedCollection new.
	component lineCells do: [ :cell |
		cell do: [ :index |
			| nodes shape |
			nodes := input lineNodes at: index.
			units := units + (nodes count: [ :node | removed includes: node ]).
			(nodes allSatisfy: [ :node | positions includesKey: node ]) ifTrue: [
				shape := input freeShapeOf: index.
				lengths add: shape first + (8 * shape second).
				units := units + 1 ] ] ].
	free := component nodeCount - fixed size.
	lineCount := component lineCount - lengths size.
	^ { units. lengths asArray. free > 0 ifTrue: [ free + lineCount ] ifFalse: [ 0 ] }
]

{ #category : #fixing }
GtsV2LabellingSearch >> entriesOf: component fixed: fixed [
	"The sorted line encodings of a fixing and its units: { entries. units }."
	| removed entries units |
	removed := fixed asSet.
	entries := OrderedCollection new.
	units := fixed size.
	component lineCells do: [ :cell |
		cell do: [ :index |
			| nodes |
			nodes := input lineNodes at: index.
			units := units + (nodes count: [ :node | removed includes: node ]).
			(nodes allSatisfy: [ :node | positions includesKey: node ]) ifTrue: [
				entries add: { (nodes inject: 0 into: [ :most :node | most max: (positions at: node) ]).
					(input maskOf: index fixed: positions) }.
				units := units + 1 ] ] ].
	^ { GtsV2LabellingOrder sorted: entries. units }
]

{ #category : #fixing }
GtsV2LabellingSearch >> nest: component [
	"The remaining free components and the split units: { components. units }."
	| remaining sizes |
	remaining := refinement inheritComponentsOf: component fixed: positions.
	sizes := remaining collect: [ :child | child nodeCount + child lineCount ].
	^ { remaining. (sizes inject: 0 into: [ :sum :size | sum + size ]) - (sizes isEmpty ifTrue: [ 0 ] ifFalse: [ sizes max ]) }
]

{ #category : #debiting }
GtsV2LabellingSearch >> lineUnitsOf: component [
	"The start charges of the lines of a call (L1 8.1 a): one map check."
	^ component lineVertices inject: 0 into: [ :sum :line |
		sum + 1 + (GtsV2WorkBudget blocks: (input freeShapeOf: line) first) ]
]

{ #category : #debiting }
GtsV2LabellingSearch >> debitFixing: component fixed: fixed meter: meter [
	"Debit the FIX-SUM and the entry sort of a fixing (L1 8.6 item 5). Answers the size of the free remainder for the debit of item 6, which the caller makes only when it goes on to discover the nested components."
	| plan entryUnits |
	plan := self plan: component fixed: fixed.
	entryUnits := plan second inject: 0 into: [ :sum :length | sum + 1 + (GtsV2WorkBudget blocks: length) ].
	meter debit: 'fix_sum' units: plan first + entryUnits.
	meter debit: 'sort_entries' units: (GtsV2WorkBudget sortChargeOf: (plan second collect: [ :length | self class entryFixedSize + length ])).
	^ plan third
]

{ #category : #debiting }
GtsV2LabellingSearch >> debitCompletion: component entries: entries nested: nestedCalls meter: meter [
	"Debit the completion of a call or of a child and answer its certificate size: the sort of the nested certificates, the check of each exchange map of consecutive equal nested certificates and the certificate itself (L1 8.6 items 9, 11 and 8)."
	| weight ordered equal |
	nestedCalls size >= 2 ifTrue: [
		meter debit: 'sort_children' units: (GtsV2WorkBudget sortChargeOf: (nestedCalls collect: [ :call | self class entryFixedSize + call weight ])).
		ordered := GtsV2LabellingOrder sorted: nestedCalls by: [ :a :b | a compareNested: b ].
		equal := 0.
		1 to: ordered size - 1 do: [ :index |
			((ordered at: index) compareCertificate: (ordered at: index + 1)) = 0 ifTrue: [ equal := equal + 1 ] ].
		equal > 0 ifTrue: [ meter debit: 'map_check' units: equal * (self lineUnitsOf: component) ] ].
	weight := self class certificateFixedSize
		+ (entries inject: 0 into: [ :sum :entry | sum + self class entryFixedSize + entry second size ])
		+ (nestedCalls inject: 0 into: [ :sum :call | sum + call weight ]).
	meter debit: 'certificate' units: 1 + (GtsV2WorkBudget blocks: weight).
	^ weight
]
