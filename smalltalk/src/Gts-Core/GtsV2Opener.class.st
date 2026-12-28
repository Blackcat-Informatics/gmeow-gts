"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2Opener,
	#superclass : #Object,
	#instVars : [ 'registry', 'hashAlgorithm', 'identifier', 'digestLength', 'statedOffset', 'end', 'lineage', 'profile', 'past', 'marksIgnored', 'observedCodes', 'canonicalClaim' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2Opener class >> candidate: item charging: charge [
	^ self new readCandidate: item charging: charge
]

{ #category : #copying }
GtsV2Opener >> postCopy [
	super postCopy.
	identifier ifNotNil: [ identifier := identifier copy ]
]

{ #category : #accessing }
GtsV2Opener >> end [
	^ end
]

{ #category : #accessing }
GtsV2Opener >> registry [
	^ registry
]

{ #category : #accessing }
GtsV2Opener >> hashAlgorithm [
	^ hashAlgorithm
]

{ #category : #accessing }
GtsV2Opener >> identifier [
	^ identifier
]

{ #category : #accessing }
GtsV2Opener >> profile [
	^ profile
]

{ #category : #accessing }
GtsV2Opener >> claimsCanonical [
	"Whether the header states the canonical form (P7, the canonical claim)."
	^ canonicalClaim = 1
]

{ #category : #testing }
GtsV2Opener >> statesCanonicalForm [
	"Whether the canonical field is present, with a form that the reader holds or not."
	^ canonicalClaim notNil
]

{ #category : #testing }
GtsV2Opener >> isMinimal [
	"Whether a header states no profile, canonical form or lineage under blake3_256 (P11 section 1, P10 QD-3)."
	^ hashAlgorithm = 1 and: [ profile isNil and: [ canonicalClaim isNil and: [ lineage isNil ] ] ]
]

{ #category : #accessing }
GtsV2Opener >> statedOffset [
	^ statedOffset
]

{ #category : #accessing }
GtsV2Opener >> past [
	^ past
]

{ #category : #accessing }
GtsV2Opener >> marksIgnored [
	^ marksIgnored
]

{ #category : #accessing }
GtsV2Opener >> marksIgnoredFor: readerRegistry [
	"The marks that a reader of registry version readerRegistry does not apply: those that are not applicable by grammar and those that name a finding or a reason that its version does not hold (P1-96, P2 5.1 and 6.1, P8 3.4 and 3.5)."
	| findings reasons |
	findings := readerRegistry <= 1 ifTrue: [ 48 ] ifFalse: [ 53 ].
	reasons := readerRegistry <= 1 ifTrue: [ 92 ] ifFalse: [ readerRegistry = 2 ifTrue: [ 98 ] ifFalse: [ 104 ] ].
	^ marksIgnored + (observedCodes count: [ :code | code key > findings or: [ code value > reasons ] ])
]

{ #category : #accessing }
GtsV2Opener >> lineage [
	^ lineage ifNotNil: [ { lineage first ifNotNil: [ :digest | digest copy ]. lineage second } ]
]

{ #category : #parsing }
GtsV2Opener >> read: item resync: isResync reader: reader [
	"Read an opener for a reader of registry version reader. A hash algorithm or canonical form that it does not hold is unknown only in a segment above that version (P2-57)."
	| bound fields |
	bound := isResync ifTrue: [ item end min: item start + 4096 ] ifFalse: [ item end ].
	fields := item fields: (isResync ifTrue: [ 11 ] ifFalse: [ 7 ]) bound: bound.
	self readPrefix: fields resync: isResync bound: bound reader: reader candidate: false.
	isResync
		ifTrue: [ self readResyncSuffix: fields item: item bound: bound ]
		ifFalse: [
			hashAlgorithm = 1 ifTrue: [
				identifier := item deriveWith: 'gts2 header' prefix: #[] from: item start to: item end ] ].
	^ self
]

{ #category : #parsing }
GtsV2Opener >> readCandidate: item charging: charge [
	| prefix fields stored |
	prefix := item cappedAt: item start + 104.
	fields := prefix fields: 11.
	self readPrefix: fields resync: true bound: prefix end reader: 1 candidate: true.
	statedOffset = (item start - 1) ifFalse: [ ^ nil ].
	charge value ifFalse: [ ^ nil ].
	stored := self readResyncSuffix: (item cursorFrom: fields offset) item: item bound: item end.
	^ identifier = stored ifTrue: [ self ]
]

{ #category : #parsing }
GtsV2Opener >> readPrefix: fields resync: isResync bound: bound reader: reader candidate: isCandidate [
	fields next uint.
	fields next uint = 2 ifFalse: [ GtsV2EnvelopeError signal: 'out_of_range' ].
	isResync ifTrue: [ self checkMarker: fields next ].
	registry := fields next uint.
	registry = 0 ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ].
	hashAlgorithm := fields next uint.
	(hashAlgorithm = 0 or: [ (isCandidate or: [ registry <= reader ]) and: [ hashAlgorithm ~= 1 ] ])
		ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	digestLength := hashAlgorithm = 1 ifTrue: [ 32 ] ifFalse: [ nil ].
	fields next optionUpTo: bound do: [ :value |
		profile := value uint.
		profile = 0 ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ] ].
	isResync ifFalse: [
		fields next optionUpTo: bound do: [ :claim |
			| code |
			code := claim uint.
			(code = 0 or: [ registry <= reader and: [ code ~= 1 ] ])
				ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
			canonicalClaim := code ] ].
	fields next optionUpTo: bound do: [ :encodedLineage |
		| pair previous body ordinal |
		pair := encodedLineage fields: 2 bound: bound.
		previous := pair next.
		body := previous byteBodyOfSize: digestLength.
		ordinal := pair next uint.
		ordinal = 0 ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ].
		lineage := { digestLength ifNotNil: [ previous bytesStartingAt: body ]. ordinal } ].
	isResync ifTrue: [ statedOffset := fields next uint ]
]

{ #category : #parsing }
GtsV2Opener >> readResyncSuffix: fields item: item bound: bound [
	| bodyEnd stored first |
	fields next optionUpTo: bound do: [ :value |
		past := value bytesStartingAt: (value byteBodyOfSize: digestLength) ].
	self checkMarks: fields next bound: bound.
	bodyEnd := fields offset.
	stored := fields next.
	first := stored byteBodyOfSize: digestLength.
	end := fields offset.
	end > bound ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ].
	hashAlgorithm = 1 ifTrue: [
		identifier := item
			deriveWith: 'gts2 header'
			prefix: #[138]
			from: item start + 1
			to: bodyEnd.
		^ stored bytesStartingAt: first ].
	^ nil
]

{ #category : #validation }
GtsV2Opener >> checkMarker: field [
	| expected start |
	expected := #[252 243 235 50 162 240 38 125 209 106 83 240 155 255 135 146].
	start := (field byteBodyOfSize: nil) - field start.
	field size - start = expected size ifFalse: [ GtsV2EnvelopeError signal: 'out_of_range' ].
	1 to: expected size do: [ :index |
		(field octetAt: start + index - 1) = (expected at: index)
			ifFalse: [ GtsV2EnvelopeError signal: 'out_of_range' ] ]
]

{ #category : #validation }
GtsV2Opener >> checkMarks: field bound: bound [
	| marks count previous mark |
	marks := field list.
	marksIgnored := 0.
	observedCodes := OrderedCollection new.
	count := 0.
	[ marks hasNext ] whileTrue: [
		mark := marks next.
		mark start >= bound ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ].
		mark checkMarkHead.
		count = 64 ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ].
		(previous isNotNil and: [ (previous compare: mark) >= 0 ])
			ifTrue: [ GtsV2EnvelopeError signal: 'unordered_or_repeated' ].
		mark checkGrammarUpTo: bound.
		([ self appliesMark: mark ] on: GtsV2EnvelopeError do: [ :error | false ])
			ifFalse: [ marksIgnored := marksIgnored + 1 ].
		previous := mark.
		count := count + 1 ]
]

{ #category : #validation }
GtsV2Opener >> appliesMark: mark [
	| count fields code |
	count := (mark typedHead: 4) argument.
	fields := mark list.
	code := fields next uint.
	^ code caseOf: {
		[ 1 ] -> [ count = 4 and: [ self appliesHostileMark: fields ] ].
		[ 2 ] -> [ count = 5 and: [ self appliesObservedMark: fields ] ].
		[ 3 ] -> [ count = 2 and: [ self appliesTarget: fields next allowScope: false ] ] }
		otherwise: [ false ]
]

{ #category : #validation }
GtsV2Opener >> appliesTarget: field allowScope: allowScope [
	| fields code start length count |
	count := (field typedHead: 4) argument.
	count = 0 ifTrue: [ ^ false ].
	fields := field list.
	code := fields next uint.
	(code = 1 and: [ count = 1 ]) ifTrue: [ ^ allowScope ].
	(code = 2 and: [ count = 3 ]) ifFalse: [ ^ false ].
	start := fields next uint.
	length := fields next uint.
	^ length > 0 and: [ start + length <= statedOffset ]
]

{ #category : #validation }
GtsV2Opener >> appliesHostileMark: fields [
	| measures previous |
	(self appliesTarget: fields next allowScope: true) ifFalse: [ ^ false ].
	(fields next uint between: 1 and: 9) ifFalse: [ ^ false ].
	measures := fields next list.
	previous := 0.
	[ measures hasNext ] whileTrue: [
		| pair field |
		pair := measures next fields: 2.
		field := pair next uint.
		(field <= previous or: [ field > 9 ]) ifTrue: [ ^ false ].
		pair next uint.
		previous := field ].
	^ true
]

{ #category : #validation }
GtsV2Opener >> appliesObservedMark: fields [
	| reason finding reasonCode |
	(self appliesTarget: fields next allowScope: false) ifFalse: [ ^ false ].
	"Decoding admits the codes of the highest registry version; marksIgnoredFor: counts the marks that the reader's version does not know (P1-96)."
	finding := fields next uint.
	(finding between: 1 and: 53) ifFalse: [ ^ false ].
	reason := fields next.
	reasonCode := 0.
	reason optionUpTo: reason end do: [ :value |
		reasonCode := value uint.
		(reasonCode between: 1 and: 104) ifFalse: [ ^ false ] ].
	fields next uint.
	observedCodes add: finding -> reasonCode.
	^ true
]
