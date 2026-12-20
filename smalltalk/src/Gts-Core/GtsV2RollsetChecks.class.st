"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2RollsetChecks,
	#superclass : #Object,
	#instVars : [ 'data' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2RollsetChecks class >> over: aProfileDataset [
	"The checks of PF-rollset over the default graph of the visible dataset of the fold of a file."
	^ self new setData: aProfileDataset
]

{ #category : #constants }
GtsV2RollsetChecks class >> namespace [
	^ 'https://w3id.org/gts/pf/rollset#'
]

{ #category : #initialization }
GtsV2RollsetChecks >> setData: aProfileDataset [
	data := aProfileDataset
]

{ #category : #checking }
GtsV2RollsetChecks >> violationsChecks: checks [
	"PF-rollset section 3, checks 1 to 6, as { check. count of judged nodes } for each failing check in the order of the checks. Check 1 judges the file as one node and stops the judgement when it fails; checks 2 to 6 judge each member alone, and the first check that fails is the one finding of the member."
	| catalogue members memberSet attached ordinals seen orderDatatype failed |
	catalogue := self catalogue.
	catalogue ifNil: [ ^ { { 1. 1 } } ].
	members := self nodesOf: 'Member'.
	memberSet := members asSet.
	attached := (self objectsOf: catalogue named: 'member') asSet.
	ordinals := Dictionary new.
	members do: [ :member |
		(self hasForms: member attached: attached) ifTrue: [ ordinals at: member put: (self ordinalOf: member) ] ].
	seen := Dictionary new.
	ordinals do: [ :ordinal | seen at: ordinal put: (seen at: ordinal ifAbsent: [ 0 ]) + 1 ].
	orderDatatype := data iriTextOf: (self objectsOf: catalogue named: 'orderDatatype') first.
	failed := Dictionary new.
	members do: [ :member |
		(self firstFailureOf: member ordinals: ordinals seen: seen orderDatatype: orderDatatype members: memberSet) ifNotNil: [ :check |
			check <= checks ifTrue: [ failed at: check put: (failed at: check ifAbsent: [ 0 ]) + 1 ] ] ].
	^ failed keys asSortedCollection collect: [ :check | { check. failed at: check } ]
]

{ #category : #private }
GtsV2RollsetChecks >> vocabulary: name [
	^ data iri: self class namespace , name
]

{ #category : #private }
GtsV2RollsetChecks >> objectsOf: node named: name [
	^ data objectsOf: node predicate: (self vocabulary: name)
]

{ #category : #private }
GtsV2RollsetChecks >> nodesOf: className [
	"The IRIs and blank nodes of the type of the vocabulary, in term order."
	| class type |
	class := self vocabulary: className.
	type := data iri: 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type'.
	(class isNil or: [ type isNil ]) ifTrue: [ ^ #() ].
	^ (data subjects select: [ :node |
		((data objectsOf: node predicate: type) includes: class) and: [ data isNode: node ] ]) asSortedCollection asArray
]

{ #category : #private }
GtsV2RollsetChecks >> oneValueOf: node named: name kind: kind [
	"The value of the only statement of a predicate, when the object is of the kind of value (2 unsigned integer, 5 octets)."
	| found |
	found := self objectsOf: node named: name.
	^ found size = 1 ifTrue: [ data valueOf: found first kind: kind ]
]

{ #category : #private }
GtsV2RollsetChecks >> binds: node [
	"The name of the identity that the only statement of binds names, or nil."
	| found text |
	found := self objectsOf: node named: 'binds'.
	found size = 1 ifFalse: [ ^ nil ].
	text := data iriTextOf: found first.
	^ #('content' 'head' 'bytes') detect: [ :name | text = (self class namespace , name) ] ifNone: [ nil ]
]

{ #category : #private }
GtsV2RollsetChecks >> catalogue [
	"Check 1: the node of the only catalogue when it states exactly one order predicate and one order datatype, each an IRI, else nil."
	| nodes |
	nodes := self nodesOf: 'Catalogue'.
	nodes size = 1 ifFalse: [ ^ nil ].
	#('orderPredicate' 'orderDatatype') do: [ :name |
		| found |
		found := self objectsOf: nodes first named: name.
		(found size = 1 and: [ data isIri: found first ]) ifFalse: [ ^ nil ] ].
	^ nodes first
]

{ #category : #private }
GtsV2RollsetChecks >> ordinalOf: member [
	^ self oneValueOf: member named: 'ordinal' kind: 2
]

{ #category : #private }
GtsV2RollsetChecks >> hasForms: member attached: attached [
	"Check 2: attached to the catalogue and exactly one statement of each property, in its form."
	(attached includes: member) ifFalse: [ ^ false ].
	(self oneValueOf: member named: 'ordinal' kind: 2) ifNil: [ ^ false ].
	(self oneValueOf: member named: 'entryCount' kind: 2) ifNil: [ ^ false ].
	(self oneValueOf: member named: 'head' kind: 5) ifNil: [ ^ false ].
	(self oneValueOf: member named: 'fileDigest' kind: 5) ifNil: [ ^ false ].
	#('orderMin' 'orderMax') do: [ :name |
		| found |
		found := self objectsOf: member named: name.
		(found size = 1 and: [ (data datatypeOf: found first) notNil ]) ifFalse: [ ^ false ] ].
	^ (self binds: member) notNil
]

{ #category : #private }
GtsV2RollsetChecks >> firstFailureOf: member ordinals: ordinals seen: seen orderDatatype: orderDatatype members: members [
	"The number of the first check that the member fails, or nil."
	| k predecessor digest |
	(ordinals includesKey: member) ifFalse: [ ^ 2 ].
	k := ordinals at: member.
	((k between: 1 and: members size) and: [ (seen at: k) = 1 ]) ifFalse: [ ^ 3 ].
	predecessor := self objectsOf: member named: 'predecessor'.
	k = 1
		ifTrue: [ predecessor isEmpty ifFalse: [ ^ 4 ] ]
		ifFalse: [
			(predecessor size = 1 and: [ self is: predecessor first ordinal: k - 1 among: members ]) ifFalse: [ ^ 4 ] ].
	digest := self objectsOf: member named: 'contentDigest'.
	(self binds: member) = 'content'
		ifTrue: [ (digest size = 1 and: [ (data valueOf: digest first kind: 5) notNil ]) ifFalse: [ ^ 5 ] ]
		ifFalse: [ digest isEmpty ifFalse: [ ^ 5 ] ].
	#('orderMin' 'orderMax') do: [ :name |
		(data datatypeOf: (self objectsOf: member named: name) first) = orderDatatype ifFalse: [ ^ 6 ] ].
	^ nil
]

{ #category : #private }
GtsV2RollsetChecks >> is: node ordinal: ordinal among: members [
	"Whether the node is a member that states exactly one ordinal of that value."
	^ (members includes: node) and: [ (self oneValueOf: node named: 'ordinal' kind: 2) = ordinal ]
]
