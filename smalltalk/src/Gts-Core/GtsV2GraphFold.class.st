"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2GraphFold,
	#superclass : #Object,
	#instVars : [ 'keys', 'ids', 'segments', 'quads', 'empty', 'named', 'annotations', 'missingValues' ],
	#category : #'Gts-Core'
}

{ #category : #initialization }
GtsV2GraphFold >> initialize [
	super initialize.
	keys := OrderedCollection new.
	ids := Dictionary new.
	segments := Dictionary new.
	quads := Set new.
	empty := Set new.
	named := Set new.
	annotations := Set new.
	missingValues := Set new
]

{ #category : #pool }
GtsV2GraphFold >> intern: key [
	^ ids at: key ifAbsent: [
		keys add: key.
		ids at: key put: keys size - 1 ]
]

{ #category : #pool }
GtsV2GraphFold >> lookup: key [
	^ ids at: key ifAbsent: [ nil ]
]

{ #category : #pool }
GtsV2GraphFold >> keyAt: id [
	"The semantic value of a pooled term: { #iri. text }, { #typed. lexical. datatype }, { #lang. lexical. language. direction }, { #blank. segment. label } or { #triple. subject. predicate. object }."
	^ keys at: id + 1
]

{ #category : #segments }
GtsV2GraphFold >> termsOf: ordinal [
	^ segments at: ordinal ifAbsentPut: [ GtsV2ResolvedTerms fold: self segment: ordinal ]
]

{ #category : #segments }
GtsV2GraphFold >> hasSegment: ordinal [
	^ segments includesKey: ordinal
]

{ #category : #values }
GtsV2GraphFold >> noteMissingValue: reference [
	"Whether the reference is new: the missing dependency of a value is reported once for the read."
	(missingValues includes: reference) ifTrue: [ ^ false ].
	missingValues add: reference.
	^ true
]

{ #category : #lines }
GtsV2GraphFold >> addRow: row [
	| kind |
	kind := row first.
	kind = #graph ifTrue: [ ^ empty add: row second ].
	row last ifNotNil: [ :graph | named add: graph ].
	kind = #annotation ifTrue: [ ^ annotations add: row ].
	quads add: row
]

{ #category : #lines }
GtsV2GraphFold >> lines [
	"The resolved lines of the read: { #quad. s. p. o. g }, { #reifierBinding. reifier. triple. g }, { #annotation. reifier. p. o. g } and { #graph. g } for an empty graph no line names."
	| result |
	result := Set new.
	result addAll: quads; addAll: annotations.
	(empty reject: [ :graph | named includes: graph ]) do: [ :graph | result add: { #graph. graph } ].
	^ result
]

{ #category : #accessing }
GtsV2GraphFold >> isSubject: id [
	"An IRI or a blank node."
	^ #(#iri #blank) includes: (self keyAt: id) first
]

{ #category : #accessing }
GtsV2GraphFold >> isIri: id [
	^ (self keyAt: id) first = #iri
]
