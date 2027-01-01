"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2MetadataGrammar,
	#superclass : #GtsV2PayloadGrammar,
	#category : #'Gts-Core'
}

{ #category : #checking }
GtsV2MetadataGrammar class >> check: type content: content bytes: bytes refusedAt: position registry: registry reader: reader headerOffset: headerOffset [
	"The checks of a snapshot (19, P10 4.1), certification (20, P11 1.1 steps 2 and 3), summary (22, P5 4.5) or
	executable (24, P12-4) payload, in the order of its bytes. A nil position applies no nesting bound; a read
	of the byte at that one-based position or a later byte signals a GtsV2FramingError with the reason
	nesting_depth. The header offset is that of the segment, or nil when it is not known. Signals
	GtsV2EnvelopeError with the reason of the first violation, and GtsV2UnknownContentCode for a value that only
	a later registry version than the reader's can hold. The rules that need another item of the segment are not
	judged here."
	| grammar |
	grammar := self new cursor: (GtsV2PayloadCursor on: bytes refusedAt: position); registry: registry; reader: reader; yourself.
	type = 19 ifTrue: [ ^ grammar snapshot ].
	type = 20 ifTrue: [ ^ grammar certificationAt: headerOffset ].
	type = 22 ifTrue: [ ^ grammar summary ].
	grammar executable: content
]

{ #category : #private }
GtsV2MetadataGrammar >> require: value from: least to: greatest [
	(value between: least and: greatest) ifFalse: [ self fail: 'out_of_range' ].
	^ value
]

{ #category : #private }
GtsV2MetadataGrammar >> requireSizeUpTo: limit [
	"The limit on the size of a payload is judged before its grammar."
	cursor bytes size > limit ifTrue: [ self fail: 'out_of_range' ]
]

{ #category : #walking }
GtsV2MetadataGrammar >> snapshot [
	cursor requireArray: 2.
	((cursor readHead: 0) between: 1 and: 3) ifFalse: [ self fail: 'unregistered_value' ].
	cursor readClosedItem.
	cursor requireEnd
]

{ #category : #walking }
GtsV2MetadataGrammar >> certificationAt: headerOffset [
	| policy stamped count |
	self requireSizeUpTo: 1048576.
	cursor requireArray: 4.
	policy := self statementAt: headerOffset.
	(cursor readHead: 4) = policy ifFalse: [ self fail: 'inconsistent_counts' ].
	policy timesRepeat: [ self bytes ].
	stamped := false.
	cursor readOptionDo: [
		stamped := true.
		self bytes ].
	stamped = (policy = 2) ifFalse: [ self fail: 'forbidden_combination' ].
	count := cursor readHead: 4.
	count > 16 ifTrue: [ self fail: 'out_of_range' ].
	(policy = 1 and: [ count > 0 ]) ifTrue: [ self fail: 'inconsistent_counts' ].
	count timesRepeat: [ self bytes ].
	cursor requireEnd
]

{ #category : #private }
GtsV2MetadataGrammar >> statementAt: headerOffset [
	"Judges the statement that the first byte string of a certification embeds and answers its policy."
	| outer length start policy |
	outer := cursor.
	length := outer readHead: 2.
	start := outer offset.
	outer skip: length.
	cursor := outer sliceFrom: start to: start + length.
	policy := self statementFieldsAt: headerOffset.
	cursor := outer.
	^ policy
]

{ #category : #private }
GtsV2MetadataGrammar >> statementFieldsAt: headerOffset [
	| policy sequence hasPrevious |
	cursor requireArray: 10.
	cursor readText = 'gts2 certification' asByteArray ifFalse: [ self fail: 'forbidden_combination' ].
	self require: (cursor readHead: 0) from: 1 to: 1.
	policy := cursor readHead: 0.
	(policy between: 1 and: 2) ifFalse: [ self fail: 'unregistered_value' ].
	cursor readDigest.
	self require: cursor readText size from: 1 to: 255.
	sequence := cursor readHead: 0.
	sequence < 1 ifTrue: [ self fail: 'out_of_range' ].
	hasPrevious := false.
	cursor readOptionDo: [
		hasPrevious := true.
		self previousBefore: headerOffset ].
	hasPrevious = (sequence > 1) ifFalse: [ self fail: 'forbidden_combination' ].
	((cursor readHead: 0) = headerOffset or: [ headerOffset isNil ]) ifFalse: [ self fail: 'inconsistent_counts' ].
	2 timesRepeat: [ self rowsOf: policy ].
	cursor requireEnd.
	(policy = 1 and: [ sequence > 1 ]) ifTrue: [ self fail: 'forbidden_combination' ].
	^ policy
]

{ #category : #private }
GtsV2MetadataGrammar >> previousBefore: headerOffset [
	"The previous carrier ends no later than the header of this one."
	| offset length |
	cursor requireArray: 4.
	offset := cursor readHead: 0.
	length := cursor readHead: 0.
	(length < 1 or: [ headerOffset notNil and: [ offset + length > headerOffset ] ]) ifTrue: [ self fail: 'out_of_range' ].
	2 timesRepeat: [ cursor readBytesOfSize: 64 ]
]

{ #category : #private }
GtsV2MetadataGrammar >> rowsOf: policy [
	"The hash or signer rows of a policy: the tags 1 to policy, in order."
	| previous complete tag |
	(cursor readHead: 4) = policy ifFalse: [ self fail: 'inconsistent_counts' ].
	previous := 0.
	complete := true.
	policy timesRepeat: [
		cursor requireArray: 2.
		tag := cursor readHead: 0.
		(tag between: 1 and: 2) ifFalse: [ self fail: 'unregistered_value' ].
		tag <= previous ifTrue: [ self fail: 'unordered_or_repeated' ].
		cursor readBytesOfSize: 64.
		tag = (previous + 1) ifFalse: [ complete := false ].
		previous := tag ].
	complete ifFalse: [ self fail: 'forbidden_combination' ]
]

{ #category : #walking }
GtsV2MetadataGrammar >> summary [
	"One or two entries in ascending order of their kind. An entry is a variant: its kind is read before its length is judged (P1-9)."
	| entries previous size kind |
	self requireSizeUpTo: 65536.
	entries := cursor readHead: 4.
	(entries between: 1 and: 2) ifFalse: [ self fail: 'wrong_length' ].
	previous := 0.
	entries timesRepeat: [
		size := cursor readHead: 4.
		size = 0 ifTrue: [ self fail: 'wrong_length' ].
		kind := self code: 2.
		size = 3 ifFalse: [ self fail: 'wrong_length' ].
		kind <= previous ifTrue: [ self fail: 'unordered_or_repeated' ].
		previous := kind.
		self code: 2.
		cursor requireArray: 4.
		kind = 1 ifTrue: [ self valueRange ] ifFalse: [ self membership ] ].
	cursor requireEnd
]

{ #category : #private }
GtsV2MetadataGrammar >> valueRange [
	| datatype low high |
	cursor readHead: 0.
	datatype := cursor readText.
	low := self value.
	(low first <= 4 and: [ datatype =
		('http://www.w3.org/2001/XMLSchema#', (#('boolean' 'nonNegativeInteger' 'integer' 'dateTime') at: low first)) asByteArray ])
		ifFalse: [ self fail: 'forbidden_combination' ].
	high := self value.
	high first = low first ifFalse: [ self fail: 'forbidden_combination' ].
	(high second first < low second first or: [
		high second first = low second first and: [ high second second < low second second ] ])
		ifTrue: [ self fail: 'out_of_range' ]
]

{ #category : #private }
GtsV2MetadataGrammar >> membership [
	| bits |
	bits := self require: (cursor readHead: 0) from: 8 to: 524288.
	bits \\ 8 = 0 ifFalse: [ self fail: 'out_of_range' ].
	self require: (cursor readHead: 0) from: 1 to: 8.
	cursor readBytesOfSize: 8.
	cursor readBytesOfSize: bits // 8
]

{ #category : #walking }
GtsV2MetadataGrammar >> executable: content [
	"The revision, then the closed descriptor of P12-9. No asset or runtime is loaded."
	| revision |
	revision := (content fields: 1) next uint.
	(revision > 1 and: [ registry > reader ]) ifTrue: [ ^ GtsV2UnknownContentCode signal ].
	self require: revision from: 1 to: 1.
	self requireSizeUpTo: 1048576.
	cursor requireArray: 15.
	self textUpTo: 4096.
	self asset.
	2 timesRepeat: [ self textUpTo: 255 ].
	(cursor readHead: 0) < 1 ifTrue: [ self fail: 'out_of_range' ].
	self asset.
	2 timesRepeat: [ self pin ].
	2 timesRepeat: [ self parameters ].
	self labels.
	2 timesRepeat: [ self ranges ].
	self labels.
	cursor requireArray: 5.
	5 timesRepeat: [ cursor readHead: 0 ].
	cursor requireEnd
]

{ #category : #private }
GtsV2MetadataGrammar >> textUpTo: limit [
	| text |
	text := cursor readText.
	self require: text size from: 1 to: limit.
	^ text
]

{ #category : #private }
GtsV2MetadataGrammar >> pin [
	cursor requireArray: 2.
	cursor requireArray: 2.
	self require: (cursor readHead: 0) from: 1 to: 1.
	cursor readDigest.
	cursor readHead: 0
]

{ #category : #private }
GtsV2MetadataGrammar >> asset [
	cursor requireArray: 2.
	self textUpTo: 4096.
	self pin
]

{ #category : #private }
GtsV2MetadataGrammar >> members: aBlock [
	(self require: (cursor readHead: 4) from: 0 to: 1024) timesRepeat: aBlock
]

{ #category : #private }
GtsV2MetadataGrammar >> parameters [
	| names name kind width |
	names := Set new.
	self members: [
		cursor requireArray: 4.
		name := self textUpTo: 255.
		(names includes: name) ifTrue: [ self fail: 'unordered_or_repeated' ].
		names add: name.
		kind := (self textUpTo: 255) asString.
		(#('int' 'uint' 'bytes' 'object') includes: kind) ifFalse: [ self fail: 'forbidden_combination' ].
		self textUpTo: 255.
		width := self require: (cursor readHead: 0) from: 1 to: 65536.
		((kind = 'object' and: [ width ~= 32 ]) or: [
			(#('int' 'uint') includes: kind) and: [ (#(1 2 4 8) includes: width) not ] ])
			ifTrue: [ self fail: 'out_of_range' ] ]
]

{ #category : #private }
GtsV2MetadataGrammar >> labels [
	"Strictly ascending in the order of the encodings."
	| previous start label |
	self members: [
		start := cursor offset.
		self textUpTo: 255.
		label := cursor bytes copyFrom: start to: cursor offset - 1.
		(previous notNil and: [ (GtsCose compareBytes: previous with: label) >= 0 ])
			ifTrue: [ self fail: 'unordered_or_repeated' ].
		previous := label ]
]

{ #category : #private }
GtsV2MetadataGrammar >> ranges [
	"Ranges { key. first index. count } that ascend and do not overlap."
	| lastKey end key first count |
	lastKey := end := 0.
	self members: [
		cursor requireArray: 3.
		key := cursor readHead: 0.
		key < 1 ifTrue: [ self fail: 'out_of_range' ].
		first := cursor readHead: 0.
		(key < lastKey or: [ key = lastKey and: [ first < end ] ]) ifTrue: [ self fail: 'unordered_or_repeated' ].
		count := cursor readHead: 0.
		count < 1 ifTrue: [ self fail: 'out_of_range' ].
		lastKey := key.
		end := first + count ]
]
