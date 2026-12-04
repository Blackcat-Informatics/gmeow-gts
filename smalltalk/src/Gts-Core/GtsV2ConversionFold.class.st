"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ConversionFold,
	#superclass : #Object,
	#instVars : [ 'graph', 'dataset', 'blankCount', 'typedValues', 'segment', 'refs', 'segments', 'rows' ],
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2ConversionFold class >> vocabulary [
	^ 'https://w3id.org/gts/conversion#'
]

{ #category : #reading }
GtsV2ConversionFold class >> fold: aByteArray [
	"The typed source fold of a first-generation file (P9 3): its RDF rows resolved in one pool together with the conversion graph. Signals GtsV2ConversionUnsupported for a source whose carried values, frame kinds or damage this fold does not model."
	^ self new fold: aByteArray
]

{ #category : #reading }
GtsV2ConversionFold >> fold: aByteArray [
	| items header |
	graph := GtsV2LabellingGraph new.
	blankCount := 0.
	typedValues := Set new.
	segments := 0.
	items := GtsCborReader itemsFrom: aByteArray.
	items isEmpty ifTrue: [ self unsupported: 'the source has no header' ].
	dataset := self blank.
	self quad: dataset predicate: 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type' object: (self iri: self class vocabulary , 'Dataset').
	items doWithIndex: [ :item :index |
		| map |
		map := GtsWire unwrapHeader: item.
		(map isDictionary) ifFalse: [ self unsupported: 'the item is not a map' ].
		(index = 1 or: [ (map includesKey: 'gts') and: [ (map includesKey: 't') not ] ])
			ifTrue: [ self addHeader: map ]
			ifFalse: [ self addFrame: map ] ].
	^ self
]

{ #category : #accessing }
GtsV2ConversionFold >> graph [
	^ graph
]

{ #category : #accessing }
GtsV2ConversionFold >> typedValues [
	^ typedValues asArray
]

{ #category : #private }
GtsV2ConversionFold >> unsupported: reason [
	^ GtsV2ConversionUnsupported signal: reason
]

{ #category : #graph }
GtsV2ConversionFold >> iri: text [
	^ graph intern: { #iri. text }
]

{ #category : #graph }
GtsV2ConversionFold >> blank [
	"A node of the conversion vocabulary: its scope is -1, so no source blank node can be one of them."
	| node |
	node := graph intern: { #blank. -1. (GtsCborWriter encode: blankCount) }.
	blankCount := blankCount + 1.
	^ node
]

{ #category : #graph }
GtsV2ConversionFold >> quad: subject predicate: predicate object: object [
	graph addRow: { #quad. subject. (self iri: predicate). object. dataset }
]

{ #category : #graph }
GtsV2ConversionFold >> literal: text [
	^ graph intern: { #typed. text. 'http://www.w3.org/2001/XMLSchema#string' }
]

{ #category : #graph }
GtsV2ConversionFold >> integer: value [
	"A typed value of kind 3 (P3 6.3), whose literal the conversion graph uses."
	| ref |
	ref := graph intern: { #typed. value printString. 'http://www.w3.org/2001/XMLSchema#integer' }.
	typedValues add: { ref. 3 }.
	^ ref
]

{ #category : #header }
GtsV2ConversionFold >> addHeader: header [
	| known profile layout catalog node |
	known := #('gts' 'v' 'cat' 'dct' 'id' 'prof' 'layout' 'meta').
	(header keys anySatisfy: [ :key | (known includes: key) not ])
		ifTrue: [ self unsupported: 'the header carries extension fields' ].
	(header includesKey: 'meta') ifTrue: [ self unsupported: 'the header carries metadata' ].
	profile := header at: 'prof' ifAbsent: [ 'generic' ].
	layout := header at: 'layout' ifAbsent: [ nil ].
	(profile isString and: [ layout isNil or: [ layout isString ] ])
		ifFalse: [ self unsupported: 'the profile or layout is not text' ].
	catalog := header at: 'cat' ifAbsent: [ Dictionary new ].
	catalog isDictionary ifFalse: [ self unsupported: 'the codec catalogue is not a map' ].
	catalog do: [ :codec |
		(codec isDictionary and: [ codec keys allSatisfy: [ :key | #('name' 'cls' 'dct' 'p') includes: key ] ])
			ifFalse: [ self unsupported: 'a codec carries extension fields' ] ].
	node := self blank.
	self quad: dataset predicate: self class vocabulary , 'segment' object: node.
	self quad: node predicate: 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type' object: (self iri: self class vocabulary , 'Segment').
	self quad: node predicate: self class vocabulary , 'ordinal' object: (self integer: segments).
	self quad: node predicate: self class vocabulary , 'profile' object: (self literal: profile).
	layout ifNotNil: [ self quad: node predicate: self class vocabulary , 'layout' object: (self literal: layout) ].
	segment := segments.
	segments := segments + 1.
	refs := OrderedCollection new
]

{ #category : #frames }
GtsV2ConversionFold >> addFrame: frame [
	| type payload |
	segment ifNil: [ self unsupported: 'a frame precedes the header' ].
	(frame keys anySatisfy: [ :key | (#('t' 'd' 'id' 'prev' 'x' 'sig') includes: key) not ])
		ifTrue: [ self unsupported: 'the frame carries fields the conversion graph states' ].
	(frame at: 'id' ifAbsent: [ nil ]) = (GtsWire contentIdForFrame: frame)
		ifFalse: [ self unsupported: 'the identifier of the frame does not hold' ].
	type := frame at: 't' ifAbsent: [ nil ].
	payload := frame at: 'd' ifAbsent: [ nil ].
	type = 'terms' ifTrue: [ ^ self addTerms: payload ].
	(#('quads' 'reifies' 'annot') includes: type) ifTrue: [ ^ self addRows: payload type: type ].
	self unsupported: 'the frame type ' , type printString , ' is not folded'
]

{ #category : #frames }
GtsV2ConversionFold >> addTerms: payload [
	payload isArray ifFalse: [ self unsupported: 'the terms payload is not an array' ].
	payload do: [ :term | refs add: (self termOf: term) ]
]

{ #category : #frames }
GtsV2ConversionFold >> termOf: term [
	"The pooled term of a source term map (P9 3)."
	| kind |
	term isDictionary ifFalse: [ self unsupported: 'a source term is not a map' ].
	kind := term at: 'k' ifAbsent: [ nil ].
	kind = 0 ifTrue: [
		self allowed: #('k' 'v') in: term.
		^ self iri: (self textOf: term at: 'v') ].
	kind = 2 ifTrue: [
		| label |
		self allowed: #('k' 'v') in: term.
		label := (term at: 'v' ifAbsent: [ '' ]) asString utf8Encoded.
		^ graph intern: { #blank. segment. (GtsCborWriter encode: { { 1 }. (label isEmpty ifTrue: [ { 1. refs size } ] ifFalse: [ { 2. label } ]) }) } ].
	kind = 1 ifTrue: [ ^ self literalOf: term ].
	self unsupported: 'the term kind ' , kind printString , ' is not folded'
]

{ #category : #frames }
GtsV2ConversionFold >> literalOf: term [
	| lexical datatype |
	self allowed: #('k' 'v' 'l' 'dt' 'dir') in: term.
	lexical := self textOf: term at: 'v'.
	(term includesKey: 'l') ifTrue: [
		| direction |
		(term includesKey: 'dt') ifTrue: [ self unsupported: 'a language literal names a datatype' ].
		direction := term at: 'dir' ifAbsent: [ nil ].
		(direction isNil or: [ #('ltr' 'rtl') includes: direction ]) ifFalse: [ self unsupported: 'the direction is not ltr or rtl' ].
		^ graph intern: { #lang. lexical. (self textOf: term at: 'l'). direction } ].
	(term includesKey: 'dir') ifTrue: [ self unsupported: 'a direction needs a language' ].
	datatype := (term includesKey: 'dt')
		ifTrue: [
			| key |
			key := graph keyAt: (self refAt: (term at: 'dt')).
			key first = #iri ifFalse: [ self unsupported: 'a datatype is not an IRI' ].
			key second ]
		ifFalse: [ 'http://www.w3.org/2001/XMLSchema#string' ].
	^ graph intern: { #typed. lexical. datatype }
]

{ #category : #frames }
GtsV2ConversionFold >> allowed: names in: term [
	(term keys allSatisfy: [ :key | names includes: key ])
		ifFalse: [ self unsupported: 'a source term carries fields the conversion graph states' ]
]

{ #category : #frames }
GtsV2ConversionFold >> textOf: term at: key [
	| value |
	value := term at: key ifAbsent: [ nil ].
	value isString ifFalse: [ self unsupported: 'a source term field is not text' ].
	^ value
]

{ #category : #frames }
GtsV2ConversionFold >> refAt: id [
	(id isInteger and: [ id between: 0 and: refs size - 1 ]) ifFalse: [ self unsupported: 'a source row names an undefined term' ].
	^ refs at: id + 1
]

{ #category : #frames }
GtsV2ConversionFold >> addRows: payload type: type [
	| width |
	payload isArray ifFalse: [ self unsupported: 'the rows payload is not an array' ].
	width := type = 'reifies' ifTrue: [ 4 ] ifFalse: [ 3 ].
	payload do: [ :row |
		| terms name |
		(row isArray and: [ row size = width or: [ row size = (width + 1) ] ]) ifFalse: [ self unsupported: 'a source row has an invalid arity' ].
		terms := (row first: width) collect: [ :id | self refAt: id ].
		name := row size > width ifTrue: [ self refAt: row last ].
		type = 'quads' ifTrue: [ graph addRow: { #quad. terms first. (terms at: 2). (terms at: 3). name } ].
		type = 'annot' ifTrue: [ graph addRow: { #annotation. terms first. (terms at: 2). (terms at: 3). name } count: 1 ].
		type = 'reifies' ifTrue: [
			graph addRow: { #reifierBinding. terms first. (graph intern: { #triple. (terms at: 2). (terms at: 3). (terms at: 4) }). name } ] ]
]

{ #category : #result }
GtsV2ConversionFold >> folded [
	"The fold in the form the labelling reads, with the folded size of the canonical candidate: its lines, its typed values and its nested triples (P9 6)."
	| reached nested stack |
	reached := Set new.
	stack := OrderedCollection new.
	graph lines do: [ :row | row allButFirst do: [ :each | each ifNotNil: [ stack add: each ] ] ].
	typedValues do: [ :value | stack add: value first ].
	nested := 0.
	[ stack isEmpty ] whileFalse: [
		| id key |
		id := stack removeLast.
		(reached includes: id) ifFalse: [
			reached add: id.
			key := graph keyAt: id.
			key first = #triple ifTrue: [
				((graph keyAt: key fourth) first = #triple) ifTrue: [ nested := nested + 1 ].
				stack addAll: key allButFirst ] ] ].
	^ GtsV2LabellingFolded graph: graph records: nil typedValues: self typedValues blobs: #()
		size: graph lines size + typedValues size + nested
]
