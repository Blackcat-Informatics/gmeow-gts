"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SourceRecords,
	#superclass : #Object,
	#instVars : [ 'fold', 'terms', 'frames', 'blocked', 'lost', 'replayed', 'records', 'definitions', 'residuals', 'values', 'digests', 'textDigests' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2SourceRecords class >> segment: ordinal [
	"The clear source records of one segment of registry version 3, by which the claims of its summaries and source indexes are judged (P5 4.5 and 4.7). The ordinary frames are kept by position. The definitions are read, and their digests formed, only when a claim needs them; the decoded rows, records and members are those that the fold of the segment keeps."
	^ self new setSegment: ordinal
]

{ #category : #encoding }
GtsV2SourceRecords class >> digest: record [
	"SHA-256 of the deterministic encoding of a record (P5-23b, P5-23g)."
	^ GtsV2SealedHash sha256: (GtsCborWriter encode: record)
]

{ #category : #initialization }
GtsV2SourceRecords >> setSegment: ordinal [
	fold := GtsV2GraphFold new.
	terms := GtsV2ResolvedTerms fold: fold segment: ordinal.
	frames := OrderedCollection new.
	blocked := lost := false.
	replayed := 0.
	records := Dictionary new.
	definitions := Dictionary new.
	residuals := Set new.
	values := Dictionary new.
	digests := Dictionary new.
	textDigests := Dictionary new
]

{ #category : #recording }
GtsV2SourceRecords >> observeType: type at: position linked: linked [
	"Advance one ordinary position. A sealed frame and a frame of an unknown type leave every later claim unverified, where nothing contradicts it (P5-23c, P5-23h). A broken link folds nothing of its frame."
	frames add: { position. type. linked and: [ lost not ] }.
	(self isOpaqueType: type) ifTrue: [ blocked := true ]
]

{ #category : #recording }
GtsV2SourceRecords >> observeLostItem [
	"An item that is no frame, or a damaged region: from it on, the ordinary positions and the term ids of the segment are unknown (P3 2.8), and no later claim is verified."
	lost := blocked := true
]

{ #category : #private }
GtsV2SourceRecords >> isOpaqueType: type [
	^ type isNil or: [ type = 18 or: [ (type between: 1 and: 26) not ] ]
]

{ #category : #testing }
GtsV2SourceRecords >> isBlocked [
	^ blocked
]

{ #category : #testing }
GtsV2SourceRecords >> isOpaqueAt: ordinary [
	"Whether the frame at an ordinary position is sealed, of a type that the reader does not hold, behind a broken link or after a lost item, so that no record of it can be compared."
	^ (frames at: ordinary + 1) third not or: [ self isOpaqueType: (self typeAt: ordinary) ]
]

{ #category : #accessing }
GtsV2SourceRecords >> typeAt: ordinary [
	^ (frames at: ordinary + 1) second
]

{ #category : #accessing }
GtsV2SourceRecords >> positionAt: ordinary [
	^ (frames at: ordinary + 1) first
]

{ #category : #accessing }
GtsV2SourceRecords >> recordAt: ordinary [
	"The folded rows or records of the frame at an ordinary position as { entry. the first term id after it. hidden before. in doubt }, or nil when the fold does not hold the frame."
	^ records at: (self positionAt: ordinary) ifAbsent: [ nil ]
]

{ #category : #accessing }
GtsV2SourceRecords >> definitionsAt: ordinary [
	"The definitions of the folded terms frame at an ordinary position as { first id. number }, or nil."
	^ definitions at: (self positionAt: ordinary) ifAbsent: [ nil ]
]

{ #category : #replaying }
GtsV2SourceRecords >> replay: entries [
	"Read the graph entries of the segment that have arrived since the last claim, in item order. The value of a term of tag 5 or 7 is never read here, and an opened sealed frame reserves its ids and defines none."
	| sealed |
	replayed = entries size ifTrue: [ ^ self ].
	sealed := ((frames select: [ :frame | frame second = 18 ]) collect: [ :frame | frame first ]) asSet.
	replayed + 1 to: entries size do: [ :index |
		| entry |
		entry := entries at: index.
		entry first caseOf: {
			[ #reserve ] -> [
				terms reserve: ((sealed includes: entry second)
					ifTrue: [ entry third collect: [ :run | { 8. run second } ] ]
					ifFalse: [ entry third ]) ].
			[ #terms ] -> [
				(sealed includes: entry second)
					ifTrue: [ terms reserve: { { 8. (entry fourth blocks inject: 0 into: [ :sum :block | sum + block second first size ]) } } ]
					ifFalse: [ self define: entry ] ].
			[ #rows ] -> [ records at: entry fourth put: { entry. terms nextId. (entry at: 8). (entry at: 7) } ].
			[ #records ] -> [
				records at: entry second second put: { entry. terms nextId. (entry second at: 8). (entry second at: 6) } ] } ].
	replayed := entries size
]

{ #category : #private }
GtsV2SourceRecords >> define: entry [
	| first wires |
	first := terms nextId.
	wires := terms wireTermsOf: entry fourth.
	terms addWireTerms: wires values: [ :digest :length | nil ] inDoubt: (entry at: 5) canonical: false.
	wires withIndexDo: [ :wire :index |
		| id |
		id := first + index - 1.
		wire first = 6 ifTrue: [ values at: id put: wire second ].
		((#(5 7) includes: wire first)
			or: [ wire first = 4 and: [ wire allButFirst anySatisfy: [ :part | part < id and: [ self isResidual: part ] ] ] ])
			ifTrue: [ residuals add: id ] ].
	(entry at: 5) ifFalse: [ definitions at: entry second put: { first. wires size } ]
]

{ #category : #terms }
GtsV2SourceRecords >> isResidual: id [
	"Whether a term depends on a definition of tag 5 or 7 (P5-23g)."
	^ (residuals includes: id) or: [ #(5 7) includes: (terms kindAt: id) ]
]

{ #category : #terms }
GtsV2SourceRecords >> kindOf: id [
	^ terms kindAt: id
]

{ #category : #terms }
GtsV2SourceRecords >> isDefined: id [
	"Whether a folded terms frame holds the definition of an id."
	^ definitions anySatisfy: [ :range | id >= range first and: [ id < (range first + range second) ] ]
]

{ #category : #terms }
GtsV2SourceRecords >> valueOf: id [
	"The parts of an inline typed value, or nil for a term of another form."
	^ values at: id ifAbsent: [ nil ]
]

{ #category : #terms }
GtsV2SourceRecords >> resolvedId: id [
	^ terms resolvedId: id
]

{ #category : #terms }
GtsV2SourceRecords >> resolve: id in: record [
	"The identity of the term that an occurrence of a record names, or nil where the dictionary does not give it at the arrival of the record."
	^ (id >= record second or: [ record fourth ])
		ifFalse: [ terms valueAt: id hiddenBefore: record third inDoubt: false ]
]

{ #category : #terms }
GtsV2SourceRecords >> resolve: id hiddenBefore: hidden [
	^ terms valueAt: id hiddenBefore: hidden inDoubt: false
]

{ #category : #terms }
GtsV2SourceRecords >> termAt: identity [
	"The term of an identity, as GtsV2GraphFold keeps it."
	^ fold keyAt: identity
]

{ #category : #digests }
GtsV2SourceRecords >> digestOf: identity [
	"D of P5-23b, formed once for each distinct term. The components of a triple are earlier terms."
	^ digests at: identity ifAbsent: [
		| pending |
		pending := OrderedCollection with: identity.
		[ pending isEmpty ] whileFalse: [
			| term open |
			term := fold keyAt: pending last.
			open := term first == #triple
				ifTrue: [ term allButFirst reject: [ :part | digests includesKey: part ] ]
				ifFalse: [ #() ].
			open isEmpty
				ifTrue: [ digests at: pending removeLast put: (self digestOfTerm: term) ]
				ifFalse: [ pending addAll: open ] ].
		digests at: identity ]
]

{ #category : #private }
GtsV2SourceRecords >> digestOfTerm: term [
	^ self class digest: (term first caseOf: {
		[ #iri ] -> [ { 1. term second } ].
		[ #blank ] -> [ { 0. term third } ].
		[ #typed ] -> [ { 2. term second. 1. (self digestOfText: term third) } ].
		[ #lang ] -> [
			{ 2. term second. (#(nil 'ltr' 'rtl') indexOf: term fourth) + 1. (self digestOfText: term third) } ].
		[ #triple ] -> [ { 3 } , (term allButFirst collect: [ :part | digests at: part ]) ] })
]

{ #category : #private }
GtsV2SourceRecords >> digestOfText: text [
	"The digest of a datatype or language string, formed once."
	^ textDigests at: text ifAbsentPut: [ self class digest: text ]
]
