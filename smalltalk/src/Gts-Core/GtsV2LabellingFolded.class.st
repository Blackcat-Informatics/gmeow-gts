"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingFolded,
	#superclass : #Object,
	#instVars : [ 'graph', 'records', 'typedValues', 'blobEntries', 'foldedSize', 'lines', 'bodies', 'weights', 'order', 'nested', 'lowered', 'nodes', 'sources', 'blankSources', 'blankCount', 'blankNodes' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingFolded class >> graph: aLabellingGraph records: aLabellingRecords typedValues: values blobs: entries size: size [
	"The resolved fold of a segment or of the file: its pool and lines, its records, its typed values as { pooled term. kind }, its blob entries as { present. name. length. media types }, and the size of its folded frames (P3 6.1)."
	^ self new setGraph: aLabellingGraph records: aLabellingRecords typedValues: values blobs: entries size: size
]

{ #category : #initialization }
GtsV2LabellingFolded >> setGraph: aLabellingGraph records: aLabellingRecords typedValues: values blobs: entries size: size [
	graph := aLabellingGraph.
	records := aLabellingRecords.
	typedValues := values.
	blobEntries := entries.
	foldedSize := size.
	^ self
]

{ #category : #accessing }
GtsV2LabellingFolded >> foldedSize [
	^ foldedSize
]

{ #category : #accessing }
GtsV2LabellingFolded >> held [
	"Whether a row or a record stayed opaque: the content digest is then absent (P3 6.5)."
	^ graph heldRows or: [ records notNil and: [ records held ] ]
]

{ #category : #accessing }
GtsV2LabellingFolded >> widthRefused [
	^ graph widthRefused
]

{ #category : #accessing }
GtsV2LabellingFolded >> lineCount [
	^ self lines size
]

{ #category : #accessing }
GtsV2LabellingFolded >> recordCount [
	^ self bodies size
]

{ #category : #accessing }
GtsV2LabellingFolded >> blankCount [
	"The number of blank nodes of the fold that the labelling reached."
	self input.
	^ blankCount
]

{ #category : #accessing }
GtsV2LabellingFolded >> predicateOccurrences [
	"The accepted quad rows per predicate as { pooled term. count } (a repeated row counted each time), the statistics of an index claim."
	^ graph predicateRows associations collect: [ :each | { each key. each value } ]
]

{ #category : #accessing }
GtsV2LabellingFolded >> blankNodes [
	"The input term number of each blank node of the fold, by pooled term."
	self input.
	^ blankNodes
]

{ #category : #accessing }
GtsV2LabellingFolded >> graph [
	^ graph
]

{ #category : #accessing }
GtsV2LabellingFolded >> records [
	^ records
]

{ #category : #accessing }
GtsV2LabellingFolded >> typedValues [
	^ typedValues
]

{ #category : #accessing }
GtsV2LabellingFolded >> blobEntries [
	^ blobEntries
]

{ #category : #accessing }
GtsV2LabellingFolded >> keyAt: id [
	^ graph keyAt: id
]

{ #category : #lines }
GtsV2LabellingFolded >> lines [
	"The lines as { kind. pooled terms. graph or nil. count or nil }: the quad (16r40), reifier binding (16r41) and annotation (16r42) lines and the empty graphs no line names (16r43)."
	^ lines ifNil: [
		lines := graph lines asArray collect: [ :row |
			| kind |
			kind := row first.
			kind = #quad ifTrue: [ { 16r40. { row second. (row at: 3). (row at: 4) }. row last. nil } ] ifFalse: [
			kind = #reifierBinding ifTrue: [ { 16r41. { row second. (row at: 3) }. row last. nil } ] ifFalse: [
			kind = #annotation ifTrue: [ { 16r42. { row second. (row at: 3). (row at: 4) }. row last. (graph countOf: row) } ] ifFalse: [
			{ 16r43. { row second }. nil. nil } ] ] ] ] ]
]

{ #category : #records }
GtsV2LabellingFolded >> bodies [
	"The record bodies of the fold (P3 6.4): the bindings, the suppression entries, the blob declarations and the typed values."
	^ bodies ifNil: [
		| result |
		result := OrderedCollection new.
		records ifNotNil: [
			records boundBindings do: [ :binding |
				result add: { 1. { { #slot. binding first }. (self referentBody: binding second) } } ].
			records suppressionEntries do: [ :entry | result add: (self suppressionBody: entry) ] ].
		blobEntries do: [ :entry |
			result add: { 3. { (entry first ifTrue: [ 1 ] ifFalse: [ 2 ]). entry second. entry third. entry fourth } } ].
		typedValues do: [ :value | result add: { 4. { value second. { #slot. value first } } } ].
		bodies := result asArray ]
]

{ #category : #records }
GtsV2LabellingFolded >> referentBody: referent [
	referent first = #blob ifTrue: [ ^ { 1. { referent second. referent third } } ].
	^ { (referent first = #frame ifTrue: [ 2 ] ifFalse: [ 3 ]). referent second }
]

{ #category : #records }
GtsV2LabellingFolded >> suppressionBody: entry [
	| kind slots |
	kind := entry first.
	slots := entry second collect: [ :leaf | { #slot. leaf } ].
	kind = 5 ifTrue: [ ^ { 2. { kind. { entry fourth second. entry fourth third } } } ].
	kind = 8 ifTrue: [ ^ { 2. { kind. slots first. (self referentBody: entry fourth) } } ].
	(#(2 6 7) includes: kind) ifTrue: [
		^ { 2. { kind } , slots , { (entry third ifNil: [ { 1 } ] ifNotNil: [ :name | { 2. { #slot. name } } ]) } } ].
	^ { 2. { kind. slots first } }
]

{ #category : #parts }
GtsV2LabellingFolded >> partsOf: field do: aBlock [
	"The parts of a record body in wire order: { #head. n } for an array, { #slot. pooled term } for a term, and the integers, texts and byte strings. A ground term expands to its pair or its triple (P3 6.4)."
	| pending |
	pending := OrderedCollection with: field.
	[ pending isNotEmpty ] whileTrue: [
		| part |
		part := pending removeLast.
		((part isArray and: [ part notEmpty and: [ part first == #slot ] ]) and: [ part second isInteger not ])
			ifTrue: [
				| ground |
				ground := records termAt: part second.
				part := ground first = #pair
					ifTrue: [ { 2. ground second. ground third } ]
					ifFalse: [ { 3. { #slot. ground second }. { #slot. ground third }. { #slot. ground fourth } } ] ].
		(part isArray and: [ part isEmpty or: [ part first ~~ #slot ] ])
			ifTrue: [
				aBlock value: { #head. part size }.
				part reverseDo: [ :child | pending add: child ] ]
			ifFalse: [ aBlock value: part ] ]
]

{ #category : #weighing }
GtsV2LabellingFolded >> headSize: count [
	count < 24 ifTrue: [ ^ 1 ].
	#(1 2 4 8) do: [ :width | count < (1 bitShift: 8 * width) ifTrue: [ ^ 1 + width ] ].
	^ 9
]

{ #category : #weighing }
GtsV2LabellingFolded >> textSize: text [
	^ text utf8Encoded size
]

{ #category : #weighing }
GtsV2LabellingFolded >> datatypeSize: direction [
	^ 'http://www.w3.org/1999/02/22-rdf-syntax-ns#' size + (direction ifNil: [ 'langString' size ] ifNotNil: [ 'dirLangString' size ])
]

{ #category : #weighing }
GtsV2LabellingFolded >> leafWeight: key [
	| kind |
	kind := key first.
	kind = #blank ifTrue: [ ^ 9 ].
	kind = #iri ifTrue: [ ^ 9 + (self textSize: key second) ].
	kind = #typed ifTrue: [ ^ 19 + (self textSize: key second) + (self textSize: key third) ].
	^ 27 + (self textSize: key second) + (self textSize: (key at: 3)) + (self datatypeSize: (key at: 4)) + ((key at: 4) ifNil: [ 0 ] ifNotNil: [ 1 ])
]

{ #category : #weighing }
GtsV2LabellingFolded >> weightOf: ref [
	"The weight of one term, found with the terms it reaches (P3 6.5); a triple inside a triple weighs 9 and is noted."
	| pending |
	weights ifNil: [ weights := Dictionary new. order := OrderedCollection new. nested := Set new ].
	pending := OrderedCollection with: ref.
	[ pending isEmpty ] whileFalse: [
		| current key |
		current := pending last.
		(weights includesKey: current)
			ifTrue: [ pending removeLast ]
			ifFalse: [
				key := graph keyAt: current.
				key first ~= #triple
					ifTrue: [
						weights at: current put: (self leafWeight: key).
						order add: current.
						pending removeLast ]
					ifFalse: [
						| unmeasured |
						unmeasured := key allButFirst reject: [ :child | weights includesKey: child ].
						unmeasured isEmpty
							ifTrue: [
								| weight |
								weight := 1.
								key allButFirst do: [ :child |
									((graph keyAt: child) first = #triple)
										ifTrue: [ nested add: child. weight := weight + 9 ]
										ifFalse: [ weight := weight + (weights at: child) ] ].
								weights at: current put: weight.
								order add: current.
								pending removeLast ]
							ifFalse: [ pending addAll: unmeasured ] ] ] ].
	^ weights at: ref
]

{ #category : #weighing }
GtsV2LabellingFolded >> weight [
	"The weight of the fold (P3 6.5): the header and terms of each line, the records and the nested terms."
	| total |
	weights ifNil: [ weights := Dictionary new. order := OrderedCollection new. nested := Set new ].
	total := 0.
	self lines do: [ :line |
		| refs |
		refs := line third ifNil: [ line second ] ifNotNil: [ :name | line second copyWith: name ].
		total := total + (line first = 16r43 ifTrue: [ 1 ] ifFalse: [ 1 + (line fourth ifNil: [ 0 ] ifNotNil: [ 8 ]) + 1 ]).
		refs do: [ :ref | total := total + (self weightOf: ref) ] ].
	self bodies do: [ :body | total := total + (self weightOfBody: body) ].
	nested do: [ :ref | total := total + 36 + (weights at: ref) ].
	^ total
]

{ #category : #weighing }
GtsV2LabellingFolded >> weightOfBody: body [
	| weight |
	weight := 17.
	self partsOf: body do: [ :part |
		part isInteger
			ifTrue: [ weight := weight + (self headSize: part) ]
			ifFalse: [
				part isString
					ifTrue: [ | length | length := part utf8Encoded size. weight := weight + (self headSize: length) + length ]
					ifFalse: [
						part isArray
							ifTrue: [
								part first == #slot
									ifTrue: [ weight := weight + 2 + (self weightOf: part second) ]
									ifFalse: [ weight := weight + (self headSize: part second) ] ]
							ifFalse: [ weight := weight + (self headSize: part size) + part size ] ] ] ].
	^ weight
]

{ #category : #lowering }
GtsV2LabellingFolded >> lowerLiteral: key [
	| datatype |
	key first = #typed ifTrue: [ ^ { #literal. key second utf8Encoded. key third utf8Encoded. nil. nil } ].
	datatype := 'http://www.w3.org/1999/02/22-rdf-syntax-ns#' , ((key at: 4) ifNil: [ 'langString' ] ifNotNil: [ 'dirLangString' ]).
	^ { #literal. key second utf8Encoded. datatype utf8Encoded. (key at: 3) utf8Encoded. (key at: 4) }
]

{ #category : #lowering }
GtsV2LabellingFolded >> blankSourceOf: key [
	| label |
	label := key third.
	^ GtsCborWriter encode: { key second. (label isString ifTrue: [ label asByteArray ] ifFalse: [ label ]) }
]

{ #category : #lowering }
GtsV2LabellingFolded >> sourceOf: ref [
	"The source identifier of a term inside a term node digest (P3 6.3)."
	| key |
	^ sources at: ref ifAbsent: [
		| source |
		key := graph keyAt: ref.
		key first = #iri ifTrue: [ source := GtsCborWriter encode: (GtsCborWriter encode: { 1. key second }) ].
		key first = #blank ifTrue: [
			source := GtsCborWriter encode: { 0. GtsBlake3 deriveWith: 'gts2 nested term' bytes: (self blankSourceOf: key) } ].
		key first = #typed ifTrue: [
			source := GtsCborWriter encode: (GtsCborWriter encode: { 2. key second. 1. key third }) ].
		key first = #lang ifTrue: [
			source := GtsCborWriter encode: (GtsCborWriter encode: { 2. key second.
				((key at: 4) ifNil: [ 2 ] ifNotNil: [ :direction | direction = 'ltr' ifTrue: [ 3 ] ifFalse: [ 4 ] ]). (key at: 3) }) ].
		sources at: ref put: source.
		source ]
]

{ #category : #lowering }
GtsV2LabellingFolded >> input [
	"The typed L1 input of the fold. Signals GtsV2LabellingRefused of kind term_node when two nested terms would share a term node source (P3 6.3). The fold must have been weighed."
	| terms seen extra index |
	lowered ifNotNil: [ ^ lowered ].
	self weight.
	terms := OrderedCollection new.
	index := Dictionary new.
	nodes := Dictionary new.
	sources := Dictionary new.
	seen := Set new.
	extra := OrderedCollection new.
	blankCount := 0.
	blankNodes := Dictionary new.
	order do: [ :ref |
		| key |
		key := graph keyAt: ref.
		key first = #iri ifTrue: [ terms add: { #iri. key second utf8Encoded }. index at: ref put: terms size ].
		(#(typed lang) includes: key first) ifTrue: [ terms add: (self lowerLiteral: key). index at: ref put: terms size ].
		key first = #blank ifTrue: [
			| source |
			source := self blankSourceOf: key.
			terms add: { #blank. source }.
			blankCount := blankCount + 1.
			blankNodes at: ref put: terms size.
			index at: ref put: terms size ].
		key first = #triple ifTrue: [
			| children |
			children := key allButFirst collect: [ :component |
				(nested includes: component) ifTrue: [ nodes at: component ] ifFalse: [ index at: component ] ].
			(nested includes: ref) ifTrue: [
				| digest source |
				digest := GtsBlake3 deriveWith: 'gts2 nested term' bytes: (GtsCborWriter encode: (key allButFirst collect: [ :component | self sourceOf: component ])).
				(seen includes: digest) ifTrue: [ (GtsV2LabellingRefused kind: 'term_node' reason: 'collision') signal ].
				seen add: digest.
				source := GtsCborWriter encode: { digest }.
				sources at: ref put: source.
				terms add: { #blank. source }.
				nodes at: ref put: terms size.
				extra add: { 16r44. { terms size } , children. nil. nil. #[130 5 132 129 1 129 1 129 1 129 1] } ].
			terms add: { #triple } , children.
			index at: ref put: terms size ] ].
	^ lowered := self typedInput: terms index: index extra: extra
]

{ #category : #lowering }
GtsV2LabellingFolded >> typedInput: terms index: index extra: extra [
	| result slotCode seenRecords |
	result := OrderedCollection new.
	self lines do: [ :line |
		result add: { line first. (line second collect: [ :ref | index at: ref ]).
			(line third ifNotNil: [ :name | index at: name ]).
			(line fourth ifNotNil: [ :count | count min: GtsV2LabellingInput maxUint ]). nil } ].
	slotCode := #[129 1].
	seenRecords := Set new.
	self bodies do: [ :body |
		| payload refs |
		payload := WriteStream on: ByteArray new.
		refs := OrderedCollection new.
		self partsOf: body do: [ :part |
			part isInteger
				ifTrue: [ payload nextPutAll: (GtsCborWriter encode: part) ]
				ifFalse: [
					part isString
						ifTrue: [ payload nextPutAll: (GtsCborWriter encode: part) ]
						ifFalse: [
							part isArray
								ifTrue: [
									part first == #slot
										ifTrue: [ payload nextPutAll: slotCode. refs add: (index at: part second) ]
										ifFalse: [ payload nextPutAll: (self arrayHead: part second) ] ]
								ifFalse: [ payload nextPutAll: (GtsCborWriter encode: part) ] ] ] ].
		(seenRecords includes: { payload contents. refs asArray }) ifFalse: [
			seenRecords add: { payload contents. refs asArray }.
			result add: { 16r44. refs asArray. nil. nil. payload contents } ] ].
	extra do: [ :line |
		(seenRecords includes: { line fifth. line second }) ifFalse: [
			seenRecords add: { line fifth. line second }.
			result add: line ] ].
	^ GtsV2LabellingInput terms: terms asArray lines: result asArray
]

{ #category : #lowering }
GtsV2LabellingFolded >> arrayHead: count [
	count < 24 ifTrue: [ ^ ByteArray with: 16r80 + count ].
	count < 256 ifTrue: [ ^ ByteArray with: 16r98 with: count ].
	count < 65536 ifTrue: [ ^ ByteArray with: 16r99 with: (count bitShift: -8) with: (count bitAnd: 255) ].
	count < 4294967296 ifTrue: [ ^ ByteArray with: 16r9A with: (count bitShift: -24) with: ((count bitShift: -16) bitAnd: 255) with: ((count bitShift: -8) bitAnd: 255) with: (count bitAnd: 255) ].
	^ (ByteArray with: 16r9B) , (count asByteArrayOfSize: 8)
]
