"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalGraph,
	#superclass : #Object,
	#instVars : [ 'termIds', 'terms', 'rows', 'valueOctets' ],
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2CanonicalGraph class >> termsFrameBytes [
	^ 1 bitShift: 22
]

{ #category : #constants }
GtsV2CanonicalGraph class >> literalReferenceBytes [
	^ 1 bitShift: 20
]

{ #category : #constants }
GtsV2CanonicalGraph class >> valueReferenceBytes [
	^ 1 bitShift: 19
]

{ #category : #building }
GtsV2CanonicalGraph class >> pool: keyBlock rows: rows records: recordRefs values: typedValues [
	"The canonical dictionary and rows of a fold (P3 11.1). keyBlock answers the pooled key of a term; rows are { #quad. s. p. o. g }, { #reifierBinding. r. t. g }, { #annotation. r. p. o. g. count } and { #graph. g } over pooled terms; recordRefs are the pooled terms the records name; typedValues maps a pooled term to its typed value record { kind. value. ... } in the wire form. Blank terms keep their stored labels."
	^ self new buildFrom: keyBlock rows: rows records: recordRefs values: typedValues
]

{ #category : #building }
GtsV2CanonicalGraph >> buildFrom: keyBlock rows: originalRows records: recordRefs values: typedValues [
	| reachable iriNames iris ids scalars stored layers sorted |
	reachable := self reachable: keyBlock rows: originalRows records: recordRefs values: typedValues.
	iriNames := Set new.
	reachable keysAndValuesDo: [ :ref :key |
		key first = #iri ifTrue: [ iriNames add: key second ].
		(key first = #typed and: [ (typedValues includesKey: ref) not ]) ifTrue: [ iriNames add: key third ] ].
	iriNames := (iriNames asArray collect: [ :text | { text utf8Encoded. text } ])
		sort: [ :left :right | (GtsCose compareBytes: left first with: right first) <= 0 ].
	iris := Dictionary new.
	iriNames doWithIndex: [ :each :index | iris at: each second put: index - 1 ].
	terms := OrderedCollection new.
	iriNames do: [ :each | terms add: { 1. each first } ].
	ids := Dictionary new.
	reachable keysAndValuesDo: [ :ref :key | key first = #iri ifTrue: [ ids at: ref put: (iris at: key second) ] ].
	stored := Dictionary new.
	scalars := OrderedCollection new.
	reachable keysAndValuesDo: [ :ref :key |
		| wire |
		wire := nil.
		key first = #blank ifTrue: [ wire := { 3. key third } ].
		(key first = #typed or: [ key first = #lang ]) ifTrue: [
			wire := self literal: key value: (typedValues at: ref ifAbsent: [ nil ]) iris: iris stored: stored ].
		wire ifNotNil: [ scalars add: { (self orderKeyOf: wire iris: iriNames). ref. wire } ] ].
	sorted := scalars asArray sort: [ :left :right |
		(GtsV2LabellingOrder compare: left first with: right first) <= 0 ].
	sorted do: [ :each |
		ids at: each second put: terms size.
		terms add: each third ].
	layers := self layersOf: reachable.
	layers keys asSortedCollection do: [ :depth |
		| triples |
		triples := (layers at: depth) collect: [ :ref | | key |
			key := reachable at: ref.
			{ { (ids at: key second). (ids at: key third). (ids at: key fourth) }. ref } ].
		triples := triples asArray sort: [ :left :right |
			(GtsV2LabellingOrder compare: left first with: right first) <= 0 ].
		triples do: [ :each |
			ids at: each second put: terms size.
			terms add: { 4 }, each first ] ].
	termIds := ids.
	rows := GtsV2CanonicalRows sorted: (originalRows collect: [ :row | self remap: row with: ids ]).
	valueOctets := (stored keys asArray collect: [ :octets | { (stored at: octets) first. octets } ])
		sort: [ :left :right | (GtsCose compareBytes: left first with: right first) <= 0 ].
	valueOctets := valueOctets collect: [ :each | each second ].
	terms := terms asArray
]

{ #category : #building }
GtsV2CanonicalGraph >> reachable: keyBlock rows: rows records: recordRefs values: typedValues [
	| found pending |
	found := Dictionary new.
	pending := OrderedCollection new.
	rows do: [ :row |
		((row first = #annotation ifTrue: [ row copyFrom: 2 to: 5 ] ifFalse: [ row allButFirst ]) reject: [ :each | each isNil ])
			do: [ :each | pending add: each ] ].
	pending addAll: recordRefs; addAll: typedValues keys.
	[ pending isEmpty ] whileFalse: [
		| ref key |
		ref := pending removeLast.
		(found includesKey: ref) ifFalse: [
			key := keyBlock value: ref.
			found at: ref put: key.
			key first = #triple ifTrue: [ pending add: key second; add: key third; add: key fourth ] ] ].
	^ found
]

{ #category : #building }
GtsV2CanonicalGraph >> layersOf: reachable [
	| depths layers |
	depths := Dictionary new.
	layers := Dictionary new.
	reachable keys asSortedCollection do: [ :ref |
		| key |
		key := reachable at: ref.
		key first = #triple ifTrue: [
			| depth |
			depth := 1 + ((key allButFirst collect: [ :child | depths at: child ifAbsent: [ 0 ] ]) inject: 0 into: [ :most :each | most max: each ]).
			depths at: ref put: depth.
			(layers at: depth ifAbsentPut: [ OrderedCollection new ]) add: ref ] ].
	^ layers
]

{ #category : #building }
GtsV2CanonicalGraph >> literal: key value: typed iris: iris stored: stored [
	"The wire term of a literal: a typed value, a reference or inline text."
	| lexical form text |
	typed ifNotNil: [
		| octets |
		octets := typed second.
		(typed first = 5 and: [ octets size >= self class valueReferenceBytes ]) ifTrue: [
			| reference |
			reference := self reference: octets stored: stored.
			^ { 7. reference first. reference second } ].
		^ { 6. typed } ].
	lexical := key second utf8Encoded.
	key first = #typed
		ifTrue: [ form := 1 ]
		ifFalse: [ form := key fourth = 'ltr' ifTrue: [ 3 ] ifFalse: [ key fourth = 'rtl' ifTrue: [ 4 ] ifFalse: [ 2 ] ] ].
	text := key first = #typed
		ifTrue: [ iris at: key third ]
		ifFalse: [ nil ].
	lexical size >= self class literalReferenceBytes ifTrue: [
		| reference |
		reference := self reference: lexical stored: stored.
		^ { 5. reference first. reference second. form. text. (key first = #lang ifTrue: [ key third ]) } ].
	^ { 2. lexical. form. text. (key first = #lang ifTrue: [ key third ]) }
]

{ #category : #building }
GtsV2CanonicalGraph >> reference: octets stored: stored [
	^ stored at: octets ifAbsentPut: [ { GtsBlake3 deriveWith: 'gts2 unit' bytes: octets. octets size } ]
]

{ #category : #building }
GtsV2CanonicalGraph >> orderKeyOf: wire iris: iriNames [
	"The sort key of a scalar wire term (P3 2.4)."
	| kind form value |
	kind := wire first.
	kind = 3 ifTrue: [ ^ { 5. wire second } ].
	kind = 7 ifTrue: [ ^ { 4. wire second. wire third } ].
	kind = 6 ifTrue: [ ^ self typedKeyOf: wire second ].
	form := kind = 2 ifTrue: [ wire third ] ifFalse: [ wire fourth ].
	value := form = 1
		ifTrue: [ (iriNames at: (kind = 2 ifTrue: [ wire fourth ] ifFalse: [ wire fifth ]) + 1) first ]
		ifFalse: [ (kind = 2 ifTrue: [ wire fifth ] ifFalse: [ wire sixth ]) utf8Encoded ].
	^ kind = 2
		ifTrue: [ { 1. wire second. form. value } ]
		ifFalse: [ { 2. wire second. wire third. form. value } ]
]

{ #category : #building }
GtsV2CanonicalGraph >> typedKeyOf: record [
	| kind |
	kind := record first.
	kind = 1 ifTrue: [ ^ { 3. 1. (record second ifTrue: [ 1 ] ifFalse: [ 0 ]) } ].
	kind = 4 ifTrue: [ ^ { 3. 4. record second. record third } ].
	^ { 3. kind. record second }
]

{ #category : #building }
GtsV2CanonicalGraph >> remap: row with: ids [
	| mapped |
	mapped := row collect: [ :each | each isInteger ifTrue: [ ids at: each ifAbsent: [ each ] ] ifFalse: [ each ] ].
	row first = #annotation ifTrue: [ mapped at: 6 put: row sixth ].
	^ mapped
]

{ #category : #accessing }
GtsV2CanonicalGraph >> termIds [
	^ termIds
]

{ #category : #accessing }
GtsV2CanonicalGraph >> terms [
	^ terms
]

{ #category : #accessing }
GtsV2CanonicalGraph >> rows [
	^ rows
]

{ #category : #accessing }
GtsV2CanonicalGraph >> valueOctets [
	^ valueOctets
]

{ #category : #framing }
GtsV2CanonicalGraph >> frames [
	"The terms frames and the row frames in canonical order, each { type. content. payload }."
	| frames first used |
	frames := OrderedCollection new.
	first := 1.
	used := 0.
	terms doWithIndex: [ :term :index |
		| weight |
		weight := 8 + (self textLengthOf: term).
		(index > first and: [ used + weight > self class termsFrameBytes ]) ifTrue: [
			frames add: (GtsV2CanonicalTerms frameOf: (terms copyFrom: first to: index - 1) base: first - 1).
			first := index.
			used := 0 ].
		used := used + weight ].
	first <= terms size ifTrue: [
		frames add: (GtsV2CanonicalTerms frameOf: (terms copyFrom: first to: terms size) base: first - 1) ].
	frames addAll: (GtsV2CanonicalRows framesOf: rows).
	^ frames
]

{ #category : #framing }
GtsV2CanonicalGraph >> textLengthOf: term [
	| kind |
	kind := term first.
	(kind = 1 or: [ kind = 2 or: [ kind = 3 ] ]) ifTrue: [ ^ term second size ].
	kind = 6 ifTrue: [ ^ (GtsCborWriter encode: term second) size ].
	^ 0
]
