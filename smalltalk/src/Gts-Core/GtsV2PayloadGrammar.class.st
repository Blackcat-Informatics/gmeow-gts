"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2PayloadGrammar,
	#superclass : #Object,
	#instVars : [ 'cursor', 'registry', 'reader', 'afterStop' ],
	#category : #'Gts-Core'
}

{ #category : #decoding }
GtsV2PayloadGrammar class >> firstFailureOfType: type content: content bytes: bytes refusedAt: position registry: registry reader: reader [
	"As firstFailureOfType:content:bytes:refusedAt:registry:reader:base: for a terms frame that states its own id base."
	^ self firstFailureOfType: type content: content bytes: bytes refusedAt: position registry: registry reader: reader base: nil
]

{ #category : #decoding }
GtsV2PayloadGrammar class >> firstFailureOfType: type content: content bytes: bytes refusedAt: position registry: registry reader: reader base: base [
	"The reason of the first failure, in byte order, of the typed grammar of a terms (1), rebuild entry (10,
	11), snapshot (19) or index (15, 21 or 25) payload over the bytes before the one-based position, or nil when the
	walk reaches no failure. A code of a later registry version signals a GtsV2UnknownContentCode, which the caller
	handles. The registry is that of the segment that holds
	the frame and the reader is the registry version that the reader declares: an unknown code is judged by
	P1 section 2.7 (see GtsV2UnknownContentCode class >> signalCode:segment:reader:introduced:). A failure of the content record stands as it
	does for the payload. The base is the count of the terms before the frame, or nil when it is not known.
	The walk has no side effect. A read of the byte at that position or a later byte signals a GtsV2FramingError with the reason
	nesting_depth, which the caller handles."
	self walkType: type content: content bytes: bytes refusedAt: position registry: registry reader: reader base: base.
	^ nil
]

{ #category : #decoding }
GtsV2PayloadGrammar class >> firstFailureOfIndexAfterStop: structural bytes: bytes refusedAt: position registry: registry reader: reader [
	"As firstFailureOfType:content:bytes:refusedAt:registry:reader: for an index that stands after the end of the fold, where a frame type or a graph tag of a later version is read past (P2-62, P5 4.3)."
	(self new cursor: (GtsV2PayloadCursor on: bytes refusedAt: position); registry: registry; reader: reader; readPastLaterCodes; yourself)
		indexStructural: structural.
	^ nil
]

{ #category : #private }
GtsV2PayloadGrammar class >> walkType: type content: content bytes: bytes refusedAt: position registry: registry reader: reader base: base [
	| grammar |
	type = 1 ifTrue: [ self checkTermsContent: content base: base newer: registry > reader ].
	type = 25 ifTrue: [ GtsV2StringIndexStore new registry: registry reader: reader; bindingOf: content ].
	(type = 10 or: [ type = 11 ]) ifTrue: [ self checkEntriesContent: content type: type ].
	grammar := self new cursor: (GtsV2PayloadCursor on: bytes refusedAt: position); registry: registry; reader: reader; yourself.
	type = 1 ifTrue: [ ^ grammar terms ].
	(#(15 21) includes: type) ifTrue: [ ^ grammar indexStructural: type = 21 ].
	type = 25 ifTrue: [ ^ grammar stringIndex ].
	type = 19 ifTrue: [ ^ grammar snapshot ].
	^ grammar entries
]

{ #category : #private }
GtsV2PayloadGrammar class >> checkTermsContent: content base: base newer: newer [
	"The content record of a terms frame. Without a base, which only the content stage holds, the record stands apart from the running term count: the base is the frame's own."
	| expected problem |
	expected := base ifNil: [ [ (content fields: 4) next uint ] on: GtsV2EnvelopeError do: [ :error | 0 ] ].
	problem := (GtsV2TermsContent read: content expecting: expected newer: newer) problem.
	problem ifNil: [ ^ self ].
	"A value of a later registry version is no failure of the record (P2-62)."
	problem asSymbol = #unsupported_critical ifTrue: [ ^ GtsV2UnknownContentCode signal ].
	GtsV2EnvelopeError signal: problem asString
]

{ #category : #private }
GtsV2PayloadGrammar class >> checkEntriesContent: content type: type [
	"The count of a recipe is at least 2 and that of a value at least 1 (P4)."
	| fields |
	fields := content fields: (type = 10 ifTrue: [ 4 ] ifFalse: [ 3 ]).
	GtsV2RdfColumns body: fields next size: 32.
	fields next uint.
	type = 10 ifTrue: [
		| media |
		media := fields next.
		media optionUpTo: media end do: [ :text | GtsV2RdfColumns text: text ] ].
	fields next uint < (type = 10 ifTrue: [ 2 ] ifFalse: [ 1 ]) ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ]
]

{ #category : #initialization }
GtsV2PayloadGrammar >> cursor: aCursor [
	cursor := aCursor
]

{ #category : #initialization }
GtsV2PayloadGrammar >> registry: version [
	registry := version
]

{ #category : #initialization }
GtsV2PayloadGrammar >> reader: version [
	reader := version
]

{ #category : #initialization }
GtsV2PayloadGrammar >> readPastLaterCodes [
	afterStop := true
]

{ #category : #private }
GtsV2PayloadGrammar >> fail: reason [
	^ GtsV2EnvelopeError signal: reason
]

{ #category : #private }
GtsV2PayloadGrammar >> code: last [
	"A content code from 1 to last. A larger code is judged by P1 section 2.7."
	^ self code: last introduced: [ :code | 0 ]
]

{ #category : #private }
GtsV2PayloadGrammar >> code: last introduced: introduced [
	"A content code from 1 to last, where the block answers the registry version that registers a larger code
	or 0 when none does. After the end of the fold a code of a later version is answered as written."
	| code |
	code := cursor readHead: 0.
	(code < 1 or: [ code > last ]) ifTrue: [
		[ GtsV2UnknownContentCode
			signalCode: code
			segment: registry
			reader: reader
			introduced: (introduced value: code) ]
			on: GtsV2UnknownContentCode
			do: [ :unknown | afterStop == true ifFalse: [ unknown pass ] ] ].
	^ code
]

{ #category : #private }
GtsV2PayloadGrammar >> frameType [
	| version last |
	version := registry min: reader.
	last := GtsV2UnknownContentCode lastFrameTypeFor: version.
	^ self code: last introduced: [ :code | GtsV2UnknownContentCode frameTypeIntroduced: code ]
]

{ #category : #private }
GtsV2PayloadGrammar >> array: aBlock [
	(cursor readHead: 4) timesRepeat: aBlock
]

{ #category : #private }
GtsV2PayloadGrammar >> uints [
	self array: [ cursor readHead: 0 ]
]

{ #category : #private }
GtsV2PayloadGrammar >> bytes [
	cursor skip: (cursor readHead: 2)
]

{ #category : #private }
GtsV2PayloadGrammar >> forms [
	self array: [ self code: 4 ]
]

{ #category : #private }
GtsV2PayloadGrammar >> graph [
	"The optional graph name of a row run or a directory entry. A tag above 2 is answered only after the end of the fold; its fields are read past as closed items."
	| size tag |
	size := cursor readHead: 4.
	size = 0 ifTrue: [ self fail: 'wrong_length' ].
	tag := self code: 2.
	tag > 2 ifTrue: [ ^ size - 1 timesRepeat: [ cursor readClosedItem ] ].
	size = tag ifFalse: [ self fail: 'wrong_length' ].
	tag = 2 ifTrue: [ cursor readHead: 0 ]
]

{ #category : #walking }
GtsV2PayloadGrammar >> terms [
	"A terms payload (P3 section 3): a record of the blocks and the languages."
	cursor requireArray: 2.
	self array: [ self block ].
	self array: [ cursor readText ].
	cursor requireEnd
]

{ #category : #private }
GtsV2PayloadGrammar >> block [
	| size kind |
	size := cursor readHead: 4.
	size = 0 ifTrue: [ self fail: 'wrong_length' ].
	kind := self code: 7.
	size = (#(4 7 2 4 6 2 3) at: kind) ifFalse: [ self fail: 'wrong_length' ].
	kind <= 2 ifTrue: [
		self uints.
		self uints.
		self bytes.
		kind = 2 ifTrue: [
			self forms.
			self uints.
			self uints ].
		^ self ].
	kind = 3 ifTrue: [ ^ self array: [ self bytes ] ].
	kind = 4 ifTrue: [ 3 timesRepeat: [ self uints ]. ^ self ].
	kind = 6 ifTrue: [ ^ self array: [ self value ] ].
	self array: [ cursor readDigest ].
	self uints.
	kind = 5 ifTrue: [
		self forms.
		self uints.
		self uints ]
]

{ #category : #private }
GtsV2PayloadGrammar >> value [
	"Reads one typed value and answers { its kind. its place in the order of the kind, a pair }, the place being nil for a byte string."
	| size kind seconds fraction |
	size := cursor readHead: 4.
	size = 0 ifTrue: [ self fail: 'wrong_length' ].
	kind := self code: 5.
	size = (kind = 4 ifTrue: [ 3 ] ifFalse: [ 2 ]) ifFalse: [ self fail: 'wrong_length' ].
	kind = 1 ifTrue: [
		| start |
		start := cursor offset.
		cursor readHead: 7.
		(cursor offset = (start + 1) and: [ (cursor bytes at: start) between: 244 and: 245 ])
			ifFalse: [ self fail: 'wrong_type' ].
		^ { kind. { (cursor bytes at: start) - 244. 0 } } ].
	kind = 2 ifTrue: [ ^ { kind. { cursor readHead: 0. 0 } } ].
	kind = 3 ifTrue: [ ^ { kind. { cursor readInteger. 0 } } ].
	kind = 4 ifTrue: [
		seconds := cursor readInteger.
		(seconds between: -62135596800 and: 253402300799) ifFalse: [ self fail: 'out_of_range' ].
		fraction := cursor readHead: 0.
		fraction > 999999999 ifTrue: [ self fail: 'out_of_range' ].
		^ { kind. { seconds. fraction } } ].
	self bytes.
	^ { kind. nil }
]

{ #category : #walking }
GtsV2PayloadGrammar >> entries [
	"The entry list of a recipe or value frame (P4): digest and length pairs."
	self array: [
		cursor requireArray: 2.
		cursor readDigest.
		cursor readHead: 0 ].
	cursor requireEnd
]

{ #category : #walking }
GtsV2PayloadGrammar >> snapshot [
	"The payload of a snapshot (P10 4.1): a role from 1 to 3 at every registry version and one item of the closed grammar."
	cursor requireArray: 2.
	((cursor readHead: 0) between: 1 and: 3) ifFalse: [ self fail: 'unregistered_value' ].
	cursor readClosedItem.
	cursor requireEnd
]

{ #category : #walking }
GtsV2PayloadGrammar >> stringIndex [
	"The payload of a string_index (P5-23d): seed, segment length, segment count and the fingerprints. No count is trusted for an allocation: the fingerprints are skipped."
	| length count size |
	cursor requireArray: 4.
	cursor readHead: 0.
	length := cursor readHead: 0.
	((length between: 4 and: 262144) and: [ (length bitAnd: length - 1) = 0 ])
		ifFalse: [ GtsV2EnvelopeError signal: 'out_of_range' ].
	count := cursor readHead: 0.
	(count >= 1 and: [ count <= (4294967295 // length - 2) ])
		ifFalse: [ GtsV2EnvelopeError signal: 'out_of_range' ].
	size := cursor readHead: 2.
	size = (2 * (count + 2) * length) ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	cursor skip: size.
	cursor requireEnd
]

{ #category : #walking }
GtsV2PayloadGrammar >> indexStructural: structural [
	"An index payload (P5 section 4.1), without the claims it makes."
	cursor requireArray: (structural ifTrue: [ 4 ] ifFalse: [ 6 ]).
	self array: [
		cursor requireArray: 2.
		self frameType.
		cursor readHead: 0 ].
	self array: [
		cursor requireArray: 2.
		self graph.
		self array: [
			cursor requireArray: 4.
			self frameType.
			3 timesRepeat: [ cursor readHead: 0 ] ] ].
	structural ifFalse: [
		cursor requireArray: 4.
		3 timesRepeat: [ cursor readHead: 0 ].
		self array: [
			cursor requireArray: 2.
			2 timesRepeat: [ cursor readHead: 0 ] ] ].
	cursor readDigest.
	structural ifFalse: [ cursor readOptionDo: [ cursor readDigest ] ].
	self array: [
		cursor requireArray: 3.
		cursor readDigest.
		2 timesRepeat: [ cursor readHead: 0 ] ].
	cursor requireEnd
]
