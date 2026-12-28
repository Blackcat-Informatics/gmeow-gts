"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ResolvedTerms,
	#superclass : #Object,
	#instVars : [ 'fold', 'segment', 'nextId', 'entries', 'reserved', 'previousKey' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2ResolvedTerms class >> fold: aGraphFold segment: ordinal [
	^ self new setFold: aGraphFold segment: ordinal
]

{ #category : #initialization }
GtsV2ResolvedTerms >> setFold: aGraphFold segment: ordinal [
	fold := aGraphFold.
	segment := ordinal.
	nextId := 0.
	entries := Dictionary new.
	reserved := OrderedCollection new.
	previousKey := nil
]

{ #category : #accessing }
GtsV2ResolvedTerms >> nextId [
	^ nextId
]

{ #category : #accessing }
GtsV2ResolvedTerms >> segment [
	^ segment
]

{ #category : #reserving }
GtsV2ResolvedTerms >> reserve: runs [
	"The identifiers of a frame that gave no terms, from its runs as { kind. count }."
	runs do: [ :run |
		reserved add: { nextId. nextId + run second. run first }.
		nextId := nextId + run second ].
	previousKey := nil
]

{ #category : #lookup }
GtsV2ResolvedTerms >> kindAt: id [
	| first last |
	entries at: id ifPresent: [ :entry | ^ entry third ].
	first := 1.
	last := reserved size.
	[ first <= last ] whileTrue: [
		| middle run |
		middle := (first + last) // 2.
		run := reserved at: middle.
		id < run first
			ifTrue: [ last := middle - 1 ]
			ifFalse: [
				id < run second ifTrue: [ ^ run third ].
				first := middle + 1 ] ].
	^ nil
]

{ #category : #lookup }
GtsV2ResolvedTerms >> invalidPosition: id valid: kinds [
	| kind |
	kind := self kindAt: id.
	^ kind notNil and: [ kind <= 7 and: [ (kinds includes: kind) not ] ]
]

{ #category : #lookup }
GtsV2ResolvedTerms >> resolvedId: id [
	^ entries at: id ifPresent: [ :entry | entry first ] ifAbsent: [ nil ]
]

{ #category : #lookup }
GtsV2ResolvedTerms >> valueAt: id hiddenBefore: hidden inDoubt: inDoubt [
	"The pooled term an identifier names under the dictionary rules at its use, or nil."
	| entry |
	entry := entries at: id ifAbsent: [ ^ nil ].
	(inDoubt or: [ entry second < hidden ]) ifTrue: [ ^ nil ].
	^ entry first
]

{ #category : #lookup }
GtsV2ResolvedTerms >> blankId: label [
	^ fold lookup: { #blank. segment. label }
]

{ #category : #adding }
GtsV2ResolvedTerms >> addPayload: payload values: valueBlock inDoubt: inDoubt canonical: canonical [
	"Resolve the terms of a verified terms payload. valueBlock answers the rebuilt octets of a { digest. length } reference, nil where it is declared but did not rebuild, #unread where it is declared and the access of the read runs no rebuild, or #absent where nothing declares it. A term whose value is unread stands by its reference (P7 3.8, by_reference). The answer is { findings. missing references. whether the declared order holds, nil when the frame declares none }, the findings being those of the literals that name a value, among #ill, #forward and #position."
	^ self addWireTerms: (self wireTermsOf: payload) values: valueBlock inDoubt: inDoubt canonical: canonical
]

{ #category : #adding }
GtsV2ResolvedTerms >> addWireTerms: wires values: valueBlock inDoubt: inDoubt canonical: canonical [
	| findings missing last lastInFrame holds kinds |
	findings := Set new.
	missing := OrderedCollection new.
	last := previousKey.
	lastInFrame := nil.
	holds := true.
	kinds := Dictionary new.
	wires do: [ :wire |
		| outcome resolved first order |
		order := self orderKeyOf: wire.
		outcome := self resolve: wire values: valueBlock.
		outcome second ifNotNil: [ :problem |
			problem isSymbol
				ifTrue: [ wire first = 5 ifTrue: [ findings add: problem ] ]
				ifFalse: [ (missing includes: problem) ifFalse: [ missing add: problem ] ] ].
		resolved := (outcome first isNil or: [ inDoubt ]) ifFalse: [ fold intern: outcome first ].
		order first ifNotNil: [ :key |
			(last notNil and: [ (self compare: key with: last) <= 0 ]) ifTrue: [ holds := false ].
			last := key.
			lastInFrame := key ].
		(canonical and: [ resolved notNil and: [ #(#typed #lang) includes: outcome first first ] ]) ifTrue: [
			(kinds at: resolved ifAbsentPut: [ wire first ]) = wire first ifFalse: [ holds := false ] ].
		first := nextId.
		(wire first = 4 and: [ resolved notNil ]) ifTrue: [
			first := (wire allButFirst collect: [ :part | (entries at: part) second ]) inject: SmallInteger maxVal into: [ :least :each | least min: each ] ].
		entries at: nextId put: { resolved. first. wire first. order second. (wire first = 1 ifTrue: [ wire third ]) }.
		nextId := nextId + 1 ].
	previousKey := canonical ifTrue: [ lastInFrame ].
	^ { findings. missing. (canonical ifTrue: [ holds ]) }
]

{ #category : #order }
GtsV2ResolvedTerms >> orderKeyOf: wire [
	"{ key or nil. depth or nil }: the sort key of a term in a canonical frame, as an Array of integers and ByteArrays."
	| kind depth |
	kind := wire first.
	kind = 1 ifTrue: [ ^ { { 0. wire third }. 0 } ].
	kind = 3 ifTrue: [ ^ { { 5. wire second }. 0 } ].
	kind = 7 ifTrue: [ ^ { { 4. wire second. wire third }. 0 } ].
	kind = 6 ifTrue: [ ^ { self typedKeyOf: wire second. 0 } ].
	kind = 4 ifTrue: [
		depth := 0.
		wire allButFirst do: [ :component |
			| entry |
			entry := entries at: component ifAbsent: [ nil ].
			entry
				ifNil: [
					| componentKind |
					componentKind := self kindAt: component.
					(componentKind isNil or: [ componentKind = 4 or: [ componentKind > 7 ] ]) ifTrue: [ ^ { nil. nil } ] ]
				ifNotNil: [
					entry fourth ifNil: [ ^ { nil. nil } ].
					depth := depth max: entry fourth ] ].
		depth := depth + 1.
		^ { { 6. depth. wire second. (wire at: 3). (wire at: 4) }. depth } ].
	^ { (self literalKeyOf: wire). 0 }
]

{ #category : #order }
GtsV2ResolvedTerms >> typedKeyOf: parts [
	| kind |
	kind := parts first.
	kind = 1 ifTrue: [ ^ { 3. 1. (parts second ifTrue: [ 1 ] ifFalse: [ 0 ]) } ].
	kind = 4 ifTrue: [ ^ { 3. 4. parts second. parts third } ].
	kind = 5 ifTrue: [ ^ { 3. 5. (parts second bytesStartingAt: parts third) } ].
	^ { 3. kind. parts second }
]

{ #category : #order }
GtsV2ResolvedTerms >> literalKeyOf: wire [
	| form formValue suffix datatype |
	form := wire at: 4.
	form = 1
		ifTrue: [
			datatype := entries at: (wire at: 5) ifAbsent: [ nil ].
			(datatype isNil or: [ datatype third ~= 1 ]) ifTrue: [ ^ nil ].
			formValue := datatype fifth ]
		ifFalse: [ formValue := (wire at: 6) utf8Encoded ].
	suffix := { form. formValue }.
	^ wire first = 5
		ifTrue: [ { 2. wire second. wire third }, suffix ]
		ifFalse: [ { 1. wire third }, suffix ]
]

{ #category : #order }
GtsV2ResolvedTerms >> compare: left with: right [
	"-1, 0 or 1 by Python tuple order over integers and byte strings."
	1 to: (left size min: right size) do: [ :index |
		| a b |
		a := left at: index.
		b := right at: index.
		a isInteger
			ifTrue: [ a = b ifFalse: [ ^ a < b ifTrue: [ -1 ] ifFalse: [ 1 ] ] ]
			ifFalse: [
				| common |
				common := a size min: b size.
				1 to: common do: [ :at |
					(a at: at) = (b at: at) ifFalse: [ ^ (a at: at) < (b at: at) ifTrue: [ -1 ] ifFalse: [ 1 ] ] ].
				a size = b size ifFalse: [ ^ a size < b size ifTrue: [ -1 ] ifFalse: [ 1 ] ] ] ].
	^ left size = right size ifTrue: [ 0 ] ifFalse: [ left size < right size ifTrue: [ -1 ] ifFalse: [ 1 ] ]
]

{ #category : #private }
GtsV2ResolvedTerms >> wireTermsOf: payload [
	"The terms of a payload as { kind. fields }: 1 { text }, 2 { text. form. datatype. language. direction }, 3 { label }, 4 { subject. predicate. object }, 5 { digest. length. form. datatype. language. direction }, 6 { typed value parts }, 7 { digest. length }. A text that is not UTF-8 is nil."
	| terms |
	terms := OrderedCollection new.
	payload blocks do: [ :block |
		| kind columns |
		kind := block first.
		columns := block second.
		kind = 1 ifTrue: [
			payload textsOf: columns do: [ :index :octets | terms add: { 1. (self textOf: octets). octets } ] ].
		kind = 2 ifTrue: [ self addTextLiterals: columns payload: payload to: terms ].
		kind = 3 ifTrue: [ columns first do: [ :label | terms add: { 3. label } ] ].
		kind = 4 ifTrue: [
			columns first withIndexDo: [ :subject :index |
				terms add: { 4. subject. (columns second at: index). (columns third at: index) } ] ].
		kind = 5 ifTrue: [ self addReferenceLiterals: columns payload: payload to: terms ].
		kind = 6 ifTrue: [ columns first do: [ :parts | terms add: { 6. parts } ] ].
		kind = 7 ifTrue: [
			columns first withIndexDo: [ :digest :index |
				terms add: { 7. digest. (columns second at: index) } ] ] ].
	^ terms
]

{ #category : #private }
GtsV2ResolvedTerms >> textOf: octets [
	^ (GtsCborText isValidUtf8: octets from: 1 to: octets size + 1)
		ifTrue: [ octets utf8Decoded ]
		ifFalse: [ nil ]
]

{ #category : #private }
GtsV2ResolvedTerms >> addTextLiterals: columns payload: payload to: terms [
	| forms datatypes tags datatypeIndex tagIndex |
	forms := columns fourth.
	datatypes := columns fifth.
	tags := columns sixth.
	datatypeIndex := 0.
	tagIndex := 0.
	payload textsOf: columns do: [ :index :octets |
		| form |
		form := forms at: index.
		form = 1
			ifTrue: [
				datatypeIndex := datatypeIndex + 1.
				terms add: { 2. (self textOf: octets). octets. 1. (datatypes at: datatypeIndex). nil. nil } ]
			ifFalse: [
				tagIndex := tagIndex + 1.
				terms add: { 2. (self textOf: octets). octets. form. nil.
					(payload languages at: (tags at: tagIndex) + 1). (#(nil nil 'ltr' 'rtl') at: form) } ] ]
]

{ #category : #private }
GtsV2ResolvedTerms >> addReferenceLiterals: columns payload: payload to: terms [
	| datatypeIndex tagIndex |
	datatypeIndex := 0.
	tagIndex := 0.
	columns first withIndexDo: [ :digest :index |
		| form |
		form := columns third at: index.
		form = 1
			ifTrue: [
				datatypeIndex := datatypeIndex + 1.
				terms add: { 5. digest. (columns second at: index). 1. (columns fourth at: datatypeIndex). nil. nil } ]
			ifFalse: [
				tagIndex := tagIndex + 1.
				terms add: { 5. digest. (columns second at: index). form. nil.
					(payload languages at: (columns fifth at: tagIndex) + 1). (#(nil nil 'ltr' 'rtl') at: form) } ] ]
]

{ #category : #private }
GtsV2ResolvedTerms >> resolve: wire values: valueBlock [
	"{ key or nil. problem }: the problem is #ill, #forward, #position, a { digest. length } reference that nothing declares, or nil."
	| kind |
	kind := wire first.
	kind = 1 ifTrue: [
		^ wire second ifNil: [ { nil. #ill } ] ifNotNil: [ :text | { { #iri. text }. nil } ] ].
	kind = 2 ifTrue: [ ^ self literal: wire text: wire second reference: nil values: valueBlock ].
	kind = 3 ifTrue: [ ^ { { #blank. segment. wire second }. nil } ].
	kind = 4 ifTrue: [ ^ self triple: wire ].
	kind = 5 ifTrue: [ ^ self literal: wire text: nil reference: { wire second. wire third } values: valueBlock ].
	kind = 6 ifTrue: [ ^ { self typedValue: wire second. nil } ].
	^ self octets: { wire second. wire third } values: valueBlock
]

{ #category : #private }
GtsV2ResolvedTerms >> typedValue: parts [
	| recorder |
	recorder := GtsV2ResolvedTypedValue new.
	GtsV2RdfTypedValue project: parts into: recorder.
	^ { #typed. recorder lexical. recorder datatype }
]

{ #category : #private }
GtsV2ResolvedTerms >> octets: reference values: valueBlock [
	| octets |
	octets := valueBlock value: reference first value: reference second.
	octets == #absent ifTrue: [ ^ { nil. reference } ].
	octets ifNil: [ ^ { nil. nil } ].
	octets == #unread ifTrue: [ ^ { { #reference. reference }. nil } ].
	^ { { #typed. (GtsV2RdfTypedValue hexOf: { octets } length: octets size). GtsV2RdfTypedValue hexBinary }. nil }
]

{ #category : #private }
GtsV2ResolvedTerms >> literal: wire text: literalText reference: reference values: valueBlock [
	| text octets datatype form |
	text := literalText.
	form := wire at: 4.
	reference ifNil: [ text ifNil: [ ^ { nil. #ill } ] ] ifNotNil: [
		octets := valueBlock value: reference first value: reference second.
		(octets isNil or: [ octets isSymbol ]) ifFalse: [
			text := self textOf: octets.
			text ifNil: [ ^ { nil. #ill } ] ] ].
	form = 1 ifTrue: [
		| local resolved |
		local := wire at: 5.
		local >= nextId ifTrue: [ ^ { nil. #forward } ].
		(self invalidPosition: local valid: #(1)) ifTrue: [ ^ { nil. #position } ].
		resolved := self resolvedId: local.
		resolved ifNil: [ ^ { nil. nil } ].
		datatype := (fold keyAt: resolved) second ].
	octets == #unread ifTrue: [ ^ { { #reference. reference. form. datatype. (wire at: 6). (wire at: 7) }. nil } ].
	text ifNil: [
		^ { nil. (octets == #absent ifTrue: [ reference ] ifFalse: [ nil ]) } ].
	^ form = 1
		ifTrue: [ { { #typed. text. datatype }. nil } ]
		ifFalse: [ { { #lang. text. (wire at: 6). (wire at: 7) }. nil } ]
]

{ #category : #private }
GtsV2ResolvedTerms >> triple: wire [
	| components resolved |
	components := wire allButFirst.
	(components anySatisfy: [ :component | component >= nextId ]) ifTrue: [ ^ { nil. #forward } ].
	((self invalidPosition: components first valid: #(1 3)) or: [
		self invalidPosition: components second valid: #(1) ]) ifTrue: [ ^ { nil. #position } ].
	resolved := components collect: [ :component | self resolvedId: component ].
	(resolved anySatisfy: [ :id | id isNil ]) ifTrue: [ ^ { nil. nil } ].
	^ { { #triple. resolved first. resolved second. resolved third }. nil }
]

{ #category : #rows }
GtsV2ResolvedTerms >> resolveRows: columns type: type hiddenBefore: hidden inDoubt: inDoubt [
	"The accepted rows of a frame, resolved, and the findings of the rows left out, as { rows. findings }: { #quad. s. p. o. g }, { #reifierBinding. reifier. triple. g }, { #annotation. reifier. p. o. g } or { #graph. g }, the graph of a row in the default graph being nil; and the findings among #forward, #opaque and #position."
	| rows findings graphs |
	rows := OrderedCollection new.
	findings := Set new.
	graphs := columns first.
	1 to: graphs size do: [ :index |
		| graph slots outcome |
		graph := graphs at: index.
		slots := self slotsOf: columns type: type at: index.
		graph ifNotNil: [ slots := slots copyWith: { graph. #(1 3) } ].
		outcome := self resolveSlots: slots hiddenBefore: hidden inDoubt: inDoubt.
		outcome isSymbol
			ifTrue: [ findings add: outcome ]
			ifFalse: [
				| name |
				name := graph ifNotNil: [ outcome last ].
				rows add: (type
					caseOf: {
						[ 2 ] -> [ { #quad. outcome first. (outcome at: 2). (outcome at: 3). name } ].
						[ 3 ] -> [ { #reifierBinding. outcome first. (outcome at: 2). name } ].
						[ 4 ] -> [ { #annotation. outcome first. (outcome at: 2). (outcome at: 3). name } ].
						[ 5 ] -> [ { #graph. name } ] }) ] ].
	^ { rows. findings }
]

{ #category : #rows }
GtsV2ResolvedTerms >> slotsOf: columns type: type at: index [
	type = 2 ifTrue: [
		^ { { (columns second at: index). #(1 3) }. { (columns third at: index). #(1) }.
			{ (columns fourth at: index). #() } } ].
	type = 3 ifTrue: [
		^ { { (columns second at: index). #(1 3) }. { (columns fourth at: index). #(4) } } ].
	type = 4 ifTrue: [
		^ { { (columns second at: index). #(1 3) }. { (columns third at: index). #(1) }.
			{ (columns fourth at: index). #() } } ].
	^ #()
]

{ #category : #rows }
GtsV2ResolvedTerms >> resolveSlots: slots hiddenBefore: hidden inDoubt: inDoubt [
	"The pooled terms of the slots, or #forward, #opaque or #position for the first reason the row is left out."
	| ids |
	(slots anySatisfy: [ :slot | slot first >= nextId ]) ifTrue: [ ^ #forward ].
	ids := slots collect: [ :slot |
		(self valueAt: slot first hiddenBefore: hidden inDoubt: inDoubt) ifNil: [ ^ #opaque ] ].
	(slots anySatisfy: [ :slot |
		slot second isNotEmpty and: [ self invalidPosition: slot first valid: slot second ] ]) ifTrue: [ ^ #position ].
	^ ids
]
