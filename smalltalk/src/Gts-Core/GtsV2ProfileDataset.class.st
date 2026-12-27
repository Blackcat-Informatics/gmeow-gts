"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ProfileDataset,
	#superclass : #Object,
	#instVars : [ 'graph', 'statements', 'inbound', 'values', 'bindingCounts', 'blobBindingCounts', 'referents', 'hiddenLines', 'visibleLines' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2ProfileDataset class >> over: aLabellingFolded [
	"The default graph of the visible dataset of a fold, and its visible bindings, as the checks of a profile that judge the whole file read them (P3, the visible dataset and visibility): the quad lines that no suppression hides, in the default graph, and the typed values of the fold."
	^ self new setFolded: aLabellingFolded
]

{ #category : #initialization }
GtsV2ProfileDataset >> setFolded: folded [
	| hidden hiddenBindings |
	graph := folded graph.
	statements := Dictionary new.
	inbound := Dictionary new.
	values := Dictionary new.
	bindingCounts := Dictionary new.
	blobBindingCounts := Dictionary new.
	referents := Dictionary new.
	hidden := hiddenLines := folded records hiddenLines.
	hiddenBindings := folded records hiddenBindings.
	graph lines do: [ :line |
		(line first = #quad and: [ line last isNil and: [ (hidden includes: line) not ] ]) ifTrue: [
			((statements at: line second ifAbsentPut: [ Dictionary new ])
				at: (line at: 3) ifAbsentPut: [ OrderedCollection new ]) add: (line at: 4).
			inbound at: (line at: 4) put: (inbound at: (line at: 4) ifAbsent: [ 0 ]) + 1 ] ].
	folded records boundBindings do: [ :binding |
		((hiddenBindings includes: binding) not and: [ binding first isInteger ]) ifTrue: [
			bindingCounts at: binding first put: (bindingCounts at: binding first ifAbsent: [ 0 ]) + 1.
			(referents at: binding first ifAbsentPut: [ OrderedCollection new ]) add: binding second.
			binding second first = #blob ifTrue: [
				blobBindingCounts at: binding first put: (blobBindingCounts at: binding first ifAbsent: [ 0 ]) + 1 ] ] ].
	folded typedValues do: [ :entry | values at: entry first put: entry third ]
]

{ #category : #accessing }
GtsV2ProfileDataset >> visibleLines [
	"Every line of the visible dataset, in any graph, that no suppression hides: { #quad. s. p. o. g }, { #reifierBinding. reifier. triple. g }, { #annotation. reifier. p. o. g } and { #graph. g } for an empty graph no line names; the graph of a line in the default graph is nil."
	^ visibleLines ifNil: [ visibleLines := graph lines asArray reject: [ :line | hiddenLines includes: line ] ]
]

{ #category : #accessing }
GtsV2ProfileDataset >> graph [
	^ graph
]

{ #category : #accessing }
GtsV2ProfileDataset >> subjects [
	"The terms that are the subject of a statement."
	^ statements keys
]

{ #category : #accessing }
GtsV2ProfileDataset >> objectsOf: subject predicate: predicate [
	"The objects of the statements of a subject with a predicate; the predicate is a term or nil for an IRI the fold does not hold."
	predicate ifNil: [ ^ #() ].
	^ (statements at: subject ifAbsent: [ ^ #() ]) at: predicate ifAbsent: [ #() ]
]

{ #category : #accessing }
GtsV2ProfileDataset >> statementsInto: node [
	"The number of statements that have the term as object."
	^ inbound at: node ifAbsent: [ 0 ]
]

{ #category : #accessing }
GtsV2ProfileDataset >> bindingsOf: term [
	^ bindingCounts at: term ifAbsent: [ 0 ]
]

{ #category : #accessing }
GtsV2ProfileDataset >> blobBindingsOf: term [
	^ blobBindingCounts at: term ifAbsent: [ 0 ]
]

{ #category : #accessing }
GtsV2ProfileDataset >> referentsOf: term [
	"The referents of the visible bindings of a term, in binding order; none for a term without a visible binding."
	^ referents at: term ifAbsent: [ #() ]
]

{ #category : #terms }
GtsV2ProfileDataset >> iri: text [
	"The term of an IRI, or nil when the fold holds none."
	^ graph lookup: { #iri. text }
]

{ #category : #terms }
GtsV2ProfileDataset >> isIri: term [
	^ (graph keyAt: term) first = #iri
]

{ #category : #terms }
GtsV2ProfileDataset >> isBlank: term [
	^ (graph keyAt: term) first = #blank
]

{ #category : #terms }
GtsV2ProfileDataset >> isNode: term [
	"An IRI or a blank node."
	^ graph isSubject: term
]

{ #category : #terms }
GtsV2ProfileDataset >> iriTextOf: term [
	"The text of an IRI term, or nil for any other term."
	| key |
	key := graph keyAt: term.
	^ key first = #iri ifTrue: [ key second ]
]

{ #category : #terms }
GtsV2ProfileDataset >> datatypeOf: term [
	"The datatype IRI of a literal term, or nil for a term that is no literal."
	| key |
	key := graph keyAt: term.
	key first = #typed ifTrue: [ ^ key third ].
	key first = #lang ifTrue: [ ^ 'http://www.w3.org/1999/02/22-rdf-syntax-ns#', ((key at: 4) ifNil: [ 'langString' ] ifNotNil: [ 'dirLangString' ]) ].
	^ nil
]

{ #category : #terms }
GtsV2ProfileDataset >> lexicalOfTyped: term [
	"The lexical form of a typed literal, or nil for any other term."
	| key |
	key := graph keyAt: term.
	^ key first = #typed ifTrue: [ key second ]
]

{ #category : #values }
GtsV2ProfileDataset >> valueOf: term kind: kind [
	"The unsigned integer (kind 2) or the octets (kind 5) that the values of the fold hold for a term, or nil when the pair of the term is of another kind."
	| record |
	record := values at: term ifAbsent: [ ^ nil ].
	record first = kind ifFalse: [ ^ nil ].
	kind = 2 ifTrue: [ ^ record second isInteger ifTrue: [ record second ] ].
	^ (record second isKindOf: ByteArray) ifTrue: [ record second ]
]

{ #category : #values }
GtsV2ProfileDataset >> valueKindOf: term [
	"The kind of the pair that the values of the fold hold for a term (1 truth, 2 unsigned integer, 4 time, 5 octets), or nil when it holds none."
	^ (values at: term ifAbsent: [ ^ nil ]) first
]

{ #category : #values }
GtsV2ProfileDataset >> hasValueOf: term kind: kind [
	"Whether the values of the fold hold a pair of the term of a kind: 4 is a time."
	^ (values at: term ifAbsent: [ ^ false ]) first = kind
]
