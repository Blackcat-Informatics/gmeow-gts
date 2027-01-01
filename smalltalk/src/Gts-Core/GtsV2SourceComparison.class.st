"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SourceComparison,
	#superclass : #Object,
	#instVars : [ 'sources', 'members', 'family', 'derived', 'derivedCount', 'opaque', 'unknown', 'ordinary' ],
	#category : #'Gts-Core'
}

{ #category : #comparing }
GtsV2SourceComparison class >> compare: payload family: family from: first to: end members: members over: sources [
	"The verdict of the comparison of an admitted source_index with the clear records that it covers (P5-23h): #verified, #unverified or #contradicted. The payload has passed the grammar, and members maps the position of each folded frame of blob declarations to its members."
	^ self new compare: payload family: family from: first to: end members: members over: sources
]

{ #category : #constants }
GtsV2SourceComparison class >> sourceTypesOf: family [
	"The frame types whose records give the keys of a family (P5-23g, revision 1)."
	^ #( #(6 9 10 12 13) #(3 4) #(7) #(2 3 4 5) #(1) #(1) ) at: family
]

{ #category : #constants }
GtsV2SourceComparison class >> reifies [
	^ 'http://www.w3.org/1999/02/22-rdf-syntax-ns#reifies'
]

{ #category : #comparing }
GtsV2SourceComparison >> compare: payload family: aFamily from: first to: end members: memberFrames over: aSourceRecords [
	| matched |
	sources := aSourceRecords.
	members := memberFrames.
	family := aFamily.
	derived := Dictionary new.
	derivedCount := 0.
	opaque := Set new.
	unknown := Set new.
	first to: end - 1 do: [ :each |
		ordinary := each.
		(sources isOpaqueAt: each)
			ifTrue: [ opaque add: each ]
			ifFalse: [
				((self class sourceTypesOf: family) includes: (sources typeAt: each)) ifTrue: [ self deriveFrame ] ] ].
	matched := 0.
	(GtsV2MetadataGrammar on: payload registry: 3 reader: 3) postingsDo: [ :key :position :ordinal |
		(((derived at: position ifAbsent: [ #() ]) at: ordinal ifAbsent: [ #() ]) includes: key)
			ifTrue: [ matched := matched + 1 ]
			ifFalse: [
				((opaque includes: position) or: [ unknown includes: { position. ordinal } ])
					ifFalse: [ ^ #contradicted ] ] ].
	matched = derivedCount ifFalse: [ ^ #contradicted ].
	^ (sources isBlocked or: [ opaque notEmpty or: [ unknown notEmpty ] ]) ifTrue: [ #unverified ] ifFalse: [ #verified ]
]

{ #category : #private }
GtsV2SourceComparison >> deriveFrame [
	| type |
	type := sources typeAt: ordinary.
	type = 1 ifTrue: [ ^ self deriveDefinitions ].
	type >= 8 ifTrue: [ ^ self deriveDeclarations ].
	(sources recordAt: ordinary)
		ifNil: [ opaque add: ordinary ]
		ifNotNil: [ :record |
			type >= 6
				ifTrue: [ self deriveEntriesOf: record ]
				ifFalse: [ self deriveRowsOf: record type: type ] ]
]

{ #category : #private }
GtsV2SourceComparison >> at: ordinal keys: keys [
	"The keys of an occurrence, or nil where they cannot be determined."
	keys ifNil: [ ^ unknown add: { ordinary. ordinal } ].
	(derived at: ordinary ifAbsentPut: [ Dictionary new ]) at: ordinal put: keys.
	derivedCount := derivedCount + keys size
]

{ #category : #private }
GtsV2SourceComparison >> digest: tuple [
	^ GtsV2SourceRecords digest: tuple
]

{ #category : #private }
GtsV2SourceComparison >> residual [
	"The one key of an occurrence that depends on a value by reference or on a foreign leaf."
	^ { self digest: #() }
]

{ #category : #deriving }
GtsV2SourceComparison >> deriveDeclarations [
	(members at: (sources positionAt: ordinary) ifAbsent: [ ^ opaque add: ordinary ]) withIndexDo: [ :member :index |
		(#(0 2 3) includes: member first) ifTrue: [
			self at: index - 1 keys: { self digest: { 'decl'. { 1. member second } } } ] ]
]

{ #category : #deriving }
GtsV2SourceComparison >> deriveDefinitions [
	| range |
	range := sources definitionsAt: ordinary.
	range ifNil: [ ^ opaque add: ordinary ].
	0 to: range second - 1 do: [ :ordinal |
		| id |
		id := range first + ordinal.
		family = 6
			ifTrue: [
				(sources kindOf: id) = 6 ifTrue: [ self at: ordinal keys: { self orderedKeyOf: (sources valueOf: id) } ].
				(sources kindOf: id) = 7 ifTrue: [ self at: ordinal keys: { ByteArray new: 17 } ] ]
			ifFalse: [
				(sources isResidual: id)
					ifTrue: [ self at: ordinal keys: self residual ]
					ifFalse: [
						self at: ordinal keys: ((sources resolvedId: id) ifNotNil: [ :identity |
							{ self digest: { 'def'. sources digestOf: identity } } , (self partsOf: identity) ]) ] ] ]
]

{ #category : #private }
GtsV2SourceComparison >> partsOf: identity [
	"The keys of the immediate components of a triple; none for another term."
	| term |
	term := sources termAt: identity.
	term first == #triple ifFalse: [ ^ #() ].
	^ (1 to: 3) collect: [ :index |
		self digest: { 'part'. index - 1. (sources digestOf: (term at: index + 1)) } ]
]

{ #category : #private }
GtsV2SourceComparison >> orderedKeyOf: parts [
	"The kind byte and the 16-byte body of a typed value (P5-23g)."
	| kind |
	kind := parts first.
	kind = 5 ifTrue: [
		^ #[5] , ((GtsV2SealedHash sha256: (parts second bytesStartingAt: parts third)) copyFrom: 1 to: 16) ].
	kind = 4 ifTrue: [
		^ #[4] , (self octets: 12 of: parts second + (1 bitShift: 64)) , (self octets: 4 of: parts third) ].
	^ (ByteArray with: kind) , (self octets: 16 of: (kind caseOf: {
		[ 1 ] -> [ parts second ifTrue: [ 1 ] ifFalse: [ 0 ] ].
		[ 2 ] -> [ parts second ].
		[ 3 ] -> [ parts second + (1 bitShift: 64) ] }))
]

{ #category : #private }
GtsV2SourceComparison >> octets: size of: value [
	"An unsigned integer in big-endian order."
	| octets rest |
	octets := ByteArray new: size.
	rest := value.
	size to: 1 by: -1 do: [ :index |
		octets at: index put: (rest bitAnd: 255).
		rest := rest bitShift: -8 ].
	^ octets
]

{ #category : #deriving }
GtsV2SourceComparison >> deriveRowsOf: record type: type [
	| columns |
	columns := record first third.
	1 to: columns first size do: [ :row |
		self at: row - 1 keys: (self
			keysOfTerms: ((2 to: 4) collect: [ :column | (columns at: column ifAbsent: [ nil ]) ifNotNil: [ :ids | ids at: row ] ])
			graph: (columns first at: row)
			type: type
			in: record) ]
]

{ #category : #deriving }
GtsV2SourceComparison >> keysOfTerms: ids graph: graph type: type in: record [
	"The keys of one row: the subject or reifier, the predicate, which a binding of a reifier does not write, and the object or triple."
	| named identities graphKey subject predicate object |
	named := (ids copyWith: graph) select: #notNil.
	identities := self identitiesOf: named in: record.
	identities isSymbol ifTrue: [ ^ identities == #residual ifTrue: [ self residual ] ifFalse: [ nil ] ].
	graphKey := graph ifNil: [ #[] ] ifNotNil: [ sources digestOf: identities last ].
	type = 5 ifTrue: [ ^ { self digest: { 'empty'. graphKey } } ].
	subject := sources digestOf: identities first.
	object := identities at: (type = 3 ifTrue: [ 2 ] ifFalse: [ 3 ]).
	type = 3 ifFalse: [ predicate := sources digestOf: identities second ].
	family = 4 ifTrue: [
		predicate ifNil: [ predicate := self digest: { 1. self class reifies } ].
		^ { self digest: { 'out'. graphKey. predicate. subject }.
			self digest: { 'in'. graphKey. predicate. sources digestOf: object }.
			self digest: { 'pred'. graphKey. predicate } } ].
	type = 4 ifTrue: [
		^ { self digest: { 'r'. graphKey. subject }.
			self digest: { 'ap'. predicate }.
			self digest: { 'ao'. sources digestOf: object } } ].
	(sources termAt: object) first == #triple ifFalse: [ ^ nil ].
	^ { self digest: { 'r'. graphKey. subject }. self digest: { 'target'. sources digestOf: object } } , (self partsOf: object)
]

{ #category : #private }
GtsV2SourceComparison >> identitiesOf: ids in: record [
	"The identities of the terms of one occurrence, #residual where one depends on a value by reference, or #unavailable where one is not defined at the arrival of the record. A source form that names a value by reference needs no value (P5-23h)."
	| identities |
	(record fourth or: [ ids anySatisfy: [ :id | id >= record second ] ]) ifTrue: [ ^ #unavailable ].
	(ids anySatisfy: [ :id | sources isResidual: id ]) ifTrue: [ ^ #residual ].
	identities := ids collect: [ :id | (sources resolve: id in: record) ifNil: [ ^ #unavailable ] ].
	^ identities asArray
]

{ #category : #deriving }
GtsV2SourceComparison >> deriveEntriesOf: record [
	record first second third withIndexDo: [ :entry :index |
		self at: index - 1 keys: (self keysOfEntry: entry in: record) ]
]

{ #category : #deriving }
GtsV2SourceComparison >> keysOfEntry: entry in: record [
	"The keys of a binding { #binding. leaves. referent } or of a suppression entry { kind. leaves. referent. whether the last leaf is a graph }. A foreign leaf stands alone or in a triple leaf, so every leaf but an id is residual."
	| identities leaves |
	(entry second anySatisfy: [ :leaf | leaf size > 1 or: [ leaf first first ~= 1 ] ]) ifTrue: [ ^ self residual ].
	identities := self identitiesOf: (entry second collect: [ :leaf | leaf first second ]) in: record.
	identities isSymbol ifTrue: [ ^ identities == #residual ifTrue: [ self residual ] ifFalse: [ nil ] ].
	leaves := identities collect: [ :identity | sources digestOf: identity ].
	entry first == #binding ifTrue: [
		^ { self digest: { 'term'. leaves first }. self digest: { 'ref'. self referent: entry third } } ].
	^ { self digest: { 'hide'. { entry first. self bodyOf: entry leaves: leaves } } }
]

{ #category : #private }
GtsV2SourceComparison >> bodyOf: entry leaves: leaves [
	"The body of a suppression entry (P3 9.2) with each leaf replaced by the digest of its term."
	| kind |
	kind := entry first.
	(#(1 3 4) includes: kind) ifTrue: [ ^ leaves first ].
	kind = 5 ifTrue: [ ^ { entry third second. entry third third } ].
	kind = 8 ifTrue: [ ^ { leaves first. self referent: entry third } ].
	^ entry fourth
		ifTrue: [ leaves allButLast , { { 2. leaves last } } ]
		ifFalse: [ leaves , { #(1) } ]
]

{ #category : #private }
GtsV2SourceComparison >> referent: referent [
	"A typed reference with its tag (P3)."
	referent first == #blob ifTrue: [ ^ { 1. { referent second. referent third } } ].
	^ { (referent first == #frame ifTrue: [ 2 ] ifFalse: [ 3 ]). referent second }
]
