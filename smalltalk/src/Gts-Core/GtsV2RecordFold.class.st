"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2RecordFold,
	#superclass : #Object,
	#instVars : [ 'graph', 'scope', 'ground', 'groundIds', 'once', 'onceSeen', 'missing', 'missingOrder', 'bindings', 'suppressions', 'matched', 'cache', 'hiddenLines', 'hiddenBindings' ],
	#category : #'Gts-Core'
}

{ #category : #folding }
GtsV2RecordFold class >> fold: frames over: aGraphFold scope: aScope [
	"The findings of the bindings and suppression frames, resolved against the final graph and the declared referents. A frame is { ordinal. position. entries. termLimit. hiddenBefore. inDoubt }; the scope is a Dictionary with #dictionaries (ordinal to GtsV2ResolvedTerms), #holders (frame identifier to the first two owning ordinals), #blobs, #frames, #commits (sets of digests and identifiers) and #state (a block answering whether a state identifier is available). The answer lists { ordinal. position. code. reason code or nil } in the P2 numbering."
	^ self new fold: frames over: aGraphFold scope: aScope
]

{ #category : #folding }
GtsV2RecordFold >> fold: frames over: aGraphFold scope: aScope [
	graph := aGraphFold.
	scope := aScope.
	ground := OrderedCollection new.
	groundIds := Dictionary new.
	once := OrderedCollection new.
	onceSeen := Set new.
	missing := Dictionary new.
	missingOrder := OrderedCollection new.
	bindings := OrderedCollection new.
	suppressions := OrderedCollection new.
	frames do: [ :frame | frame third do: [ :entry | self foldEntry: entry frame: frame ] ].
	self matchSuppressions.
	^ once , missingOrder
]

{ #category : #private }
GtsV2RecordFold >> note: code reason: reason frame: frame [
	| record |
	record := { frame first. frame second. code. reason }.
	(onceSeen includes: record) ifFalse: [
		onceSeen add: record.
		once add: record ]
]

{ #category : #private }
GtsV2RecordFold >> leavesOf: entry [
	^ entry second
]

{ #category : #private }
GtsV2RecordFold >> foldEntry: entry frame: frame [
	| leaves resolved |
	leaves := self leavesOf: entry.
	(leaves anySatisfy: [ :leaf | leaf anySatisfy: [ :node | node first = 1 and: [ node second >= frame fourth ] ] ])
		ifTrue: [ ^ self note: 22 reason: nil frame: frame ].
	resolved := OrderedCollection new.
	leaves do: [ :leaf |
		(self resolveLeaf: leaf frame: frame)
			ifNil: [ ^ self note: 25 reason: nil frame: frame ]
			ifNotNil: [ :node | resolved add: node ] ].
	entry first = #binding ifFalse: [
		^ suppressions add: { (self suppressionKey: entry leaves: resolved). frame } ].
	self foldBinding: entry term: resolved first frame: frame
]

{ #category : #private }
GtsV2RecordFold >> foldBinding: entry term: term frame: frame [
	| reason referent |
	referent := entry third.
	bindings add: { term. referent }.
	(self isGround: term) ifTrue: [ self note: 29 reason: nil frame: frame ].
	reason := self unresolved: referent.
	reason ifNotNil: [
		missing at: referent ifAbsentPut: [
			| record |
			record := { frame first. frame second. 19. reason }.
			missingOrder add: record.
			record ] ]
]

{ #category : #private }
GtsV2RecordFold >> unresolved: referent [
	"The reason code of a referent that nothing in the scope provides."
	| identifier |
	referent first = #blob ifTrue: [ ^ ((scope at: #blobs) includes: referent third) ifTrue: [ nil ] ifFalse: [ 27 ] ].
	identifier := referent second.
	referent first = #frame ifTrue: [ ^ ((scope at: #frames) includes: identifier) ifTrue: [ nil ] ifFalse: [ 28 ] ].
	((scope at: #state) value: identifier) ifTrue: [ ^ nil ].
	^ ((scope at: #commits) includes: identifier) ifTrue: [ 88 ] ifFalse: [ 29 ]
]

{ #category : #private }
GtsV2RecordFold >> suppressionKey: entry leaves: leaves [
	"{ kind. terms. graph. referent }"
	| kind |
	kind := entry first.
	kind = 5 ifTrue: [ ^ { kind. #(). nil. entry third } ].
	kind = 8 ifTrue: [ ^ { kind. leaves asArray. nil. entry third } ].
	^ entry fourth
		ifTrue: [ { kind. leaves allButLast asArray. leaves last. nil } ]
		ifFalse: [ { kind. leaves asArray. nil. nil } ]
]

{ #category : #resolving }
GtsV2RecordFold >> isGround: node [
	^ node isArray and: [ node first = #ground ]
]

{ #category : #resolving }
GtsV2RecordFold >> groundOf: term [
	^ groundIds at: term ifAbsentPut: [
		ground add: term.
		{ #ground. ground size - 1 } ]
]

{ #category : #resolving }
GtsV2RecordFold >> blank: pair ordinal: ordinal [
	"A pair names the blank node of the first segment holding its frame other than the segment of the record."
	(scope at: #holders) at: pair second ifPresent: [ :owners |
		owners do: [ :holder |
			holder = ordinal ifFalse: [
				^ (((scope at: #dictionaries) at: holder) blankId: pair third)
					ifNil: [ self groundOf: { #pair. pair second. pair third } ] ] ] ].
	^ self groundOf: { #pair. pair second. pair third }
]

{ #category : #resolving }
GtsV2RecordFold >> isSubject: node [
	^ (self isGround: node)
		ifTrue: [ (ground at: node second + 1) first = #pair ]
		ifFalse: [ graph isSubject: node ]
]

{ #category : #resolving }
GtsV2RecordFold >> resolveLeaf: program frame: frame [
	| stack dictionary |
	dictionary := (scope at: #dictionaries) at: frame first.
	stack := OrderedCollection new.
	program do: [ :instruction |
		| kind |
		kind := instruction first.
		kind = 1 ifTrue: [
			stack add: ((dictionary valueAt: instruction second hiddenBefore: frame fifth inDoubt: frame sixth)
				ifNil: [ ^ nil ]) ].
		kind = 2 ifTrue: [ stack add: (self blank: instruction ordinal: frame first) ].
		kind = 3 ifTrue: [
			| object predicate subject |
			object := stack removeLast.
			predicate := stack removeLast.
			subject := stack removeLast.
			((self isSubject: subject) and: [ (self isGround: predicate) not and: [ graph isIri: predicate ] ])
				ifFalse: [ ^ nil ].
			stack add: ((subject isInteger and: [ object isInteger ])
				ifTrue: [ graph intern: { #triple. subject. predicate. object } ]
				ifFalse: [ self groundOf: { #gtriple. subject. predicate. object } ]) ] ].
	^ stack last
]

{ #category : #matching }
GtsV2RecordFold >> termAt: node [
	^ (self isGround: node)
		ifTrue: [ ground at: node second + 1 ]
		ifFalse: [ graph keyAt: node ]
]

{ #category : #matching }
GtsV2RecordFold >> contains: term targets: targets [
	"Whether a term has a targeted term in its DAG, visiting each reachable node once; the matched targets are kept."
	| pending |
	targets isEmpty ifTrue: [ ^ false ].
	pending := OrderedCollection with: term.
	[ pending isNotEmpty ] whileTrue: [
		| current |
		current := pending last.
		(cache includesKey: current)
			ifTrue: [ pending removeLast ]
			ifFalse: [
				| key direct components unseen |
				key := self termAt: current.
				direct := false.
				(current isInteger and: [ targets includesKey: current ]) ifTrue: [
					direct := true.
					matched add: (targets at: current) ].
				components := (#(#triple #gtriple) includes: key first) ifTrue: [ key allButFirst ].
				unseen := components ifNil: [ #() ] ifNotNil: [ components reject: [ :child | cache includesKey: child ] ].
				unseen isEmpty
					ifTrue: [
						components ifNotNil: [
							direct := direct or: [ components anySatisfy: [ :child | cache at: child ] ] ].
						cache at: current put: direct.
						pending removeLast ]
					ifFalse: [ pending addAll: unseen ] ] ].
	^ cache at: term
]

{ #category : #matching }
GtsV2RecordFold >> optionsOf: row [
	"The suppression keys that target the row as a line, and the slots a term suppression looks at."
	| options slots exact graphName |
	options := OrderedCollection new.
	graphName := row last.
	row first = #graph ifTrue: [
		^ { { { 4. { row second }. nil. nil } }. { row second } } ].
	graphName ifNotNil: [ options add: { 4. { graphName }. nil. nil } ].
	row first = #quad ifTrue: [
		exact := { 2. { row second. (row at: 3). (row at: 4) }. graphName. nil }.
		slots := { row second. (row at: 3). (row at: 4) } ].
	row first = #reifierBinding ifTrue: [
		options add: { 3. { row second }. nil. nil }.
		exact := { 6. { row second. (row at: 3) }. graphName. nil }.
		slots := { row second. (row at: 3) } ].
	row first = #annotation ifTrue: [
		options add: { 3. { row second }. nil. nil }.
		exact := { 7. { row second. (row at: 3). (row at: 4) }. graphName. nil }.
		slots := { row second. (row at: 3). (row at: 4) } ].
	options add: exact.
	graphName ifNotNil: [ slots := slots copyWith: graphName ].
	^ { options. slots }
]

{ #category : #matching }
GtsV2RecordFold >> matchSuppressions [
	"Mark the suppression entries that hide a line, a binding, a blob or a term; the others are unmatched."
	| keys matchedKeys |
	keys := self walkSuppressions.
	keys do: [ :key |
		(key first = 5 and: [ (scope at: #blobs) includes: key fourth third ]) ifTrue: [ matched add: key ] ].
	matchedKeys := matched.
	suppressions do: [ :each |
		(matchedKeys includes: each first) ifFalse: [
			self note: 28 reason: (#(25 34 35 36 27 37 38 39) at: each first first) frame: each second ] ]
]

{ #category : #matching }
GtsV2RecordFold >> walkSuppressions [
	"Match the suppression keys against the lines and the bindings of the graph, remember the lines and the bindings they hide (P3, the hiding rule), and answer the distinct keys."
	| keys targets |
	keys := Set new.
	suppressions do: [ :each | keys add: each first ].
	matched := Set new.
	cache := Dictionary new.
	hiddenLines := Set new.
	hiddenBindings := Set new.
	targets := Dictionary new.
	keys do: [ :key |
		(key first = 1 and: [ key second first isInteger ]) ifTrue: [ targets at: key second first put: key ] ].
	graph lines do: [ :line |
		| found hidden |
		found := self optionsOf: line.
		hidden := false.
		found first do: [ :option |
			(keys includes: option) ifTrue: [ matched add: option. hidden := true ] ].
		found second do: [ :slot | (self contains: slot targets: targets) ifTrue: [ hidden := true ] ].
		hidden ifTrue: [ hiddenLines add: line ] ].
	bindings do: [ :binding |
		| hidden |
		hidden := false.
		(binding first isInteger) ifTrue: [
			| exact |
			exact := { 8. { binding first }. nil. binding second }.
			(keys includes: exact) ifTrue: [ matched add: exact. hidden := true ] ].
		(self contains: binding first targets: targets) ifTrue: [ hidden := true ].
		hidden ifTrue: [ hiddenBindings add: binding ] ].
	^ keys
]

{ #category : #accessing }
GtsV2RecordFold >> hiddenLines [
	"The lines of the graph that a suppression entry hides."
	hiddenLines ifNil: [ self walkSuppressions ].
	^ hiddenLines
]

{ #category : #accessing }
GtsV2RecordFold >> hiddenBindings [
	"The bindings, as { term. referent }, that a suppression entry hides."
	hiddenBindings ifNil: [ self walkSuppressions ].
	^ hiddenBindings
]
