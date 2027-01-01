"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2MetadataGrammar,
	#superclass : #GtsV2PayloadGrammar,
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2MetadataGrammar class >> on: bytes registry: registry reader: reader [
	"The grammars of the metadata frames of registry version 3 over one content record or decoded payload. A walk takes the bytes in order and signals GtsV2EnvelopeError with the reason of the first violation, GtsV2UnknownContentCode at a code of a later registry version, or GtsV2FramingError where the bytes end inside an item."
	^ self new
		cursor: (GtsV2PayloadCursor on: bytes);
		registry: registry;
		reader: reader;
		yourself
]

{ #category : #'instance creation' }
GtsV2MetadataGrammar class >> on: bytes refusedAt: position registry: registry reader: reader [
	"As on:registry:reader:, where a read of the byte at the one-based position or a later byte signals a GtsV2FramingError with the reason nesting_depth. A nil position applies no nesting bound."
	^ (self on: bytes registry: registry reader: reader)
		cursor: (GtsV2PayloadCursor on: bytes refusedAt: position);
		yourself
]

{ #category : #checking }
GtsV2MetadataGrammar class >> check: type content: content bytes: bytes refusedAt: position registry: registry reader: reader [
	"The rules of a certification (20), summary (22) or executable (24) frame that need no other item of its segment, in the order of its bytes. GtsV2MetadataAdmission judges the rest."
	| grammar |
	grammar := self on: bytes refusedAt: position registry: registry reader: reader.
	type = 20 ifTrue: [ ^ grammar certificationAt: nil ].
	type = 22 ifTrue: [ ^ grammar summary ].
	(self on: content encodedBytes registry: registry reader: reader) executableContent.
	grammar executable
]

{ #category : #private }
GtsV2MetadataGrammar >> uint [
	^ cursor readHead: 0
]

{ #category : #private }
GtsV2MetadataGrammar >> uintFrom: least to: greatest [
	"A nil greatest value sets no upper bound."
	| value |
	value := self uint.
	(value < least or: [ greatest notNil and: [ value > greatest ] ]) ifTrue: [ self fail: 'out_of_range' ].
	^ value
]

{ #category : #private }
GtsV2MetadataGrammar >> octetsOfSize: size [
	"The octets of a byte string of exactly size octets, or of any size for nil."
	| length start |
	length := cursor readHead: 2.
	(size notNil and: [ length ~= size ]) ifTrue: [ self fail: 'wrong_length' ].
	start := cursor offset.
	cursor skip: length.
	^ cursor bytes copyFrom: start to: start + length - 1
]

{ #category : #private }
GtsV2MetadataGrammar >> text [
	"The UTF-8 octets of a text."
	| start |
	start := cursor readText.
	^ cursor bytes copyFrom: start to: cursor offset - 1
]

{ #category : #private }
GtsV2MetadataGrammar >> textUpTo: limit [
	"The octets of a text of 1 through limit octets."
	| octets |
	octets := self text.
	(octets size between: 1 and: limit) ifFalse: [ self fail: 'out_of_range' ].
	^ octets
]

{ #category : #private }
GtsV2MetadataGrammar >> option: aBlock [
	"Whether the option is present; the block reads its value."
	| present |
	present := false.
	cursor readOptionDo: [
		present := true.
		aBlock value ].
	^ present
]

{ #category : #intervals }
GtsV2MetadataGrammar >> intervalBefore: position from: admittedEnd [
	"The covered interval as the last two fields of a content record: a positive count of the positions before the frame at an ordinary position, not before the end of the last admitted interval (P5-23a, P5-23g). Answers { first. end }."
	| first count |
	first := self uint.
	count := self uint.
	(count = 0 or: [ first > position or: [ count > (position - first) ] ]) ifTrue: [ self fail: 'out_of_range' ].
	first < admittedEnd ifTrue: [ self fail: 'unordered_or_repeated' ].
	^ { first. first + count }
]

{ #category : #summary }
GtsV2MetadataGrammar >> summaryContentBefore: position from: admittedEnd [
	"The content record of a summary (P5-23a). Answers the interval { first. end }."
	cursor requireArray: 2.
	^ self intervalBefore: position from: admittedEnd
]

{ #category : #summary }
GtsV2MetadataGrammar >> summary [
	"P5 4.5: one or two entries in strictly increasing order of their kind. An entry is a variant: its kind is read before its length is judged (P1-9). Answers the claims { range or nil. membership or nil }."
	| count previous claims |
	claims := Array new: 2.
	cursor bytes size > 65536 ifTrue: [ self fail: 'out_of_range' ].
	count := cursor readHead: 4.
	(count between: 1 and: 2) ifFalse: [ self fail: 'wrong_length' ].
	previous := 0.
	count timesRepeat: [
		| size kind |
		size := cursor readHead: 4.
		size = 0 ifTrue: [ self fail: 'wrong_length' ].
		kind := self code: 2.
		size = 3 ifFalse: [ self fail: 'wrong_length' ].
		kind <= previous ifTrue: [ self fail: 'unordered_or_repeated' ].
		previous := kind.
		self code: 2.
		cursor requireArray: 4.
		claims at: kind put: (kind = 1 ifTrue: [ self valueRange ] ifFalse: [ self membership ]) ].
	cursor requireEnd.
	^ claims
]

{ #category : #summary }
GtsV2MetadataGrammar >> valueRange [
	"The predicate, the datatype and the two endpoints of one ordered kind. Answers { predicate. kind. least. greatest }, an endpoint as its two order keys."
	| predicate datatype low high |
	predicate := self uint.
	datatype := self text.
	low := self typedValue.
	(low first <= 4 and: [ datatype = (self class datatypeOf: low first) ])
		ifFalse: [ self fail: 'forbidden_combination' ].
	high := self typedValue.
	high first = low first ifFalse: [ self fail: 'forbidden_combination' ].
	(high second < low second or: [ high second = low second and: [ high third < low third ] ])
		ifTrue: [ self fail: 'out_of_range' ].
	^ { predicate. low first. low allButFirst. high allButFirst }
]

{ #category : #constants }
GtsV2MetadataGrammar class >> datatypeOf: kind [
	"The octets of the datatype that P3 1.5 generates for a value kind from bool to time."
	^ ('http://www.w3.org/2001/XMLSchema#' , (#('boolean' 'nonNegativeInteger' 'integer' 'dateTime') at: kind)) asByteArray
]

{ #category : #summary }
GtsV2MetadataGrammar >> typedValue [
	"A typed_value of P3 as { kind. order key. second order key }."
	| size kind seconds nanoseconds |
	size := cursor readHead: 4.
	size = 0 ifTrue: [ self fail: 'wrong_length' ].
	kind := self code: 5.
	size = (kind = 4 ifTrue: [ 3 ] ifFalse: [ 2 ]) ifFalse: [ self fail: 'wrong_length' ].
	kind = 1 ifTrue: [ ^ { 1. (cursor readFlag ifTrue: [ 1 ] ifFalse: [ 0 ]). 0 } ].
	kind = 2 ifTrue: [ ^ { 2. self uint. 0 } ].
	kind = 3 ifTrue: [ ^ { 3. cursor readInteger. 0 } ].
	kind = 5 ifTrue: [
		self bytes.
		^ { 5. 0. 0 } ].
	seconds := cursor readInteger.
	(seconds between: -62135596800 and: 253402300799) ifFalse: [ self fail: 'out_of_range' ].
	nanoseconds := self uintFrom: 0 to: 999999999.
	^ { 4. seconds. nanoseconds }
]

{ #category : #summary }
GtsV2MetadataGrammar >> membership [
	"The bit count, the hash count, the seed and the filter octets, which are the answer."
	| bits hashes |
	bits := self uintFrom: 8 to: 524288.
	bits \\ 8 = 0 ifFalse: [ self fail: 'out_of_range' ].
	hashes := self uintFrom: 1 to: 8.
	^ { bits. hashes. self octetsOfSize: 8. self octetsOfSize: bits // 8 }
]

{ #category : #'source index' }
GtsV2MetadataGrammar >> sourceIndexContentBefore: position from: ends [
	"The content record of a source_index (P5-23g), where ends holds the end of the last admitted interval of each family. Answers { family. first. end }."
	| family interval |
	cursor requireArray: 5.
	family := self code: 6.
	self code: 1.
	self code: 2.
	interval := self intervalBefore: position from: (ends at: family ifAbsent: [ 0 ]).
	^ { family } , interval
]

{ #category : #'source index' }
GtsV2MetadataGrammar >> sourceGroupsOf: family from: first to: end [
	"The posting groups of a source_index: strictly increasing by key and position, each position inside the interval."
	| previousKey previousPosition |
	(cursor readHead: 4) timesRepeat: [
		| key position order base |
		cursor requireArray: 5.
		key := self octetsOfSize: (family = 6 ifTrue: [ 17 ] ifFalse: [ 32 ]).
		position := self uint.
		(position >= first and: [ position < end ]) ifFalse: [ self fail: 'out_of_range' ].
		previousKey ifNotNil: [
			order := GtsCose compareBytes: previousKey with: key.
			(order > 0 or: [ order = 0 and: [ previousPosition >= position ] ])
				ifTrue: [ self fail: 'unordered_or_repeated' ] ].
		previousKey := key.
		previousPosition := position.
		base := self uint.
		cursor readFlag
			ifTrue: [ self denseOrdinalsFrom: base ]
			ifFalse: [ self sparseOrdinalsFrom: base ] ].
	cursor requireEnd
]

{ #category : #'source index' }
GtsV2MetadataGrammar >> postingsDo: aBlock [
	"Each posting of an admitted source_index payload, in order, as its key, position and ordinal."
	(cursor readHead: 4) timesRepeat: [
		| key position base |
		cursor requireArray: 5.
		key := self octetsOfSize: nil.
		position := self uint.
		base := self uint.
		cursor readFlag
			ifTrue: [
				(self octetsOfSize: nil) doWithIndex: [ :octet :index |
					0 to: 7 do: [ :bit |
						(octet bitAnd: (1 bitShift: bit)) = 0 ifFalse: [
							aBlock value: key value: position value: base + (index - 1 * 8) + bit ] ] ] ]
			ifFalse: [
				aBlock value: key value: position value: base.
				(cursor readHead: 4) timesRepeat: [
					base := base + self uint.
					aBlock value: key value: position value: base ] ] ]
]

{ #category : #'source index' }
GtsV2MetadataGrammar >> sparseOrdinalsFrom: base [
	"The positive differences of the ordinals after the base. The list is written where the bitmap is not shorter."
	| count ordinal listSize bitmapSize |
	count := cursor readHead: 4.
	listSize := GtsV2WorkBudget headLengthOf: count.
	ordinal := base.
	count timesRepeat: [
		| difference |
		difference := self uint.
		difference = 0 ifTrue: [ self fail: 'unordered_or_repeated' ].
		ordinal := ordinal + difference.
		ordinal > 18446744073709551615 ifTrue: [ self fail: 'out_of_range' ].
		listSize := listSize + (GtsV2WorkBudget headLengthOf: difference) ].
	bitmapSize := ordinal - base // 8 + 1.
	(GtsV2WorkBudget headLengthOf: bitmapSize) + bitmapSize < listSize
		ifTrue: [ self fail: 'not_deterministic' ]
]

{ #category : #'source index' }
GtsV2MetadataGrammar >> denseOrdinalsFrom: base [
	"The bitmap of the ordinals from the base, least significant bit first. The bitmap is written where it is shorter than the list."
	| bitmap count last listSize |
	bitmap := self octetsOfSize: nil.
	(bitmap notEmpty and: [ bitmap first odd and: [ bitmap last ~= 0 ] ]) ifFalse: [ self fail: 'not_deterministic' ].
	(base + (bitmap size - 1 * 8) + (bitmap last highBit - 1)) > 18446744073709551615
		ifTrue: [ self fail: 'out_of_range' ].
	count := 0.
	last := 0.
	listSize := 0.
	bitmap doWithIndex: [ :octet :index |
		0 to: 7 do: [ :bit |
			(octet bitAnd: (1 bitShift: bit)) = 0 ifFalse: [
				| ordinal |
				ordinal := index - 1 * 8 + bit.
				count > 0 ifTrue: [ listSize := listSize + (GtsV2WorkBudget headLengthOf: ordinal - last) ].
				last := ordinal.
				count := count + 1 ] ] ].
	listSize := listSize + (GtsV2WorkBudget headLengthOf: count - 1).
	(GtsV2WorkBudget headLengthOf: bitmap size) + bitmap size < listSize
		ifFalse: [ self fail: 'not_deterministic' ]
]

{ #category : #executable }
GtsV2MetadataGrammar >> executableContent [
	"The content record of an executable (P12-4): the revision, a value of a later registry version above 1 only in a newer segment (P2-62)."
	| revision |
	cursor requireArray: 1.
	revision := self uint.
	revision = 1 ifTrue: [ ^ self ].
	(revision > 1 and: [ registry > reader ]) ifTrue: [ GtsV2UnknownContentCode signal ].
	self fail: 'out_of_range'
]

{ #category : #executable }
GtsV2MetadataGrammar >> executable [
	"The descriptor of an operation (P12 section 5, P12-4)."
	cursor bytes size > 1048576 ifTrue: [ self fail: 'out_of_range' ].
	cursor requireArray: 15.
	self textUpTo: 4096.
	self asset.
	2 timesRepeat: [ self textUpTo: 255 ].
	self uintFrom: 1 to: nil.
	self asset.
	2 timesRepeat: [ self pin ].
	2 timesRepeat: [ self parameters ].
	self labels.
	2 timesRepeat: [ self grants ].
	self labels.
	cursor requireArray: 5.
	5 timesRepeat: [ self uint ].
	cursor requireEnd
]

{ #category : #executable }
GtsV2MetadataGrammar >> asset [
	cursor requireArray: 2.
	self textUpTo: 4096.
	self pin
]

{ #category : #executable }
GtsV2MetadataGrammar >> pin [
	"A qualified name and a length. The algorithm is a hash_algorithm of P2."
	cursor requireArray: 2.
	cursor requireArray: 2.
	self code: 1.
	self octetsOfSize: 32.
	self uint
]

{ #category : #executable }
GtsV2MetadataGrammar >> memberCount [
	"The length of a list of a descriptor, at most 1024."
	| count |
	count := cursor readHead: 4.
	count > 1024 ifTrue: [ self fail: 'out_of_range' ].
	^ count
]

{ #category : #executable }
GtsV2MetadataGrammar >> parameters [
	"Parameters with distinct names, a type, a unit label and the width that the type admits."
	| names |
	names := Set new.
	self memberCount timesRepeat: [
		| name type width |
		cursor requireArray: 4.
		name := self textUpTo: 255.
		(names includes: name) ifTrue: [ self fail: 'unordered_or_repeated' ].
		names add: name.
		type := (self textUpTo: 255) asString.
		(#('int' 'uint' 'bytes' 'object') includes: type) ifFalse: [ self fail: 'forbidden_combination' ].
		self textUpTo: 255.
		width := self uintFrom: 1 to: 65536.
		((type = 'object' and: [ width ~= 32 ])
			or: [ (type = 'int' or: [ type = 'uint' ]) and: [ (#(1 2 4 8) includes: width) not ] ])
			ifTrue: [ self fail: 'out_of_range' ] ]
]

{ #category : #executable }
GtsV2MetadataGrammar >> labels [
	"Labels in strictly increasing order of their encodings."
	| previous |
	self memberCount timesRepeat: [
		| start encoded |
		start := cursor offset.
		self textUpTo: 255.
		encoded := cursor bytes copyFrom: start to: cursor offset - 1.
		(previous notNil and: [ (GtsCose compareBytes: previous with: encoded) >= 0 ])
			ifTrue: [ self fail: 'unordered_or_repeated' ].
		previous := encoded ]
]

{ #category : #executable }
GtsV2MetadataGrammar >> grants [
	"Field grants [field, first, count] in increasing order with disjoint ranges."
	| lastField lastEnd |
	lastField := 0.
	lastEnd := 0.
	self memberCount timesRepeat: [
		| field first |
		cursor requireArray: 3.
		field := self uintFrom: 1 to: nil.
		first := self uint.
		(field < lastField or: [ field = lastField and: [ first < lastEnd ] ])
			ifTrue: [ self fail: 'unordered_or_repeated' ].
		lastField := field.
		lastEnd := first + (self uintFrom: 1 to: nil) ]
]

{ #category : #certification }
GtsV2MetadataGrammar >> certificationAt: headerOffset [
	"P11 1.1, steps 1 to 3: the decoded limit, then the payload in the order of its bytes, with the statement decoded at its field. The contents of the signature, token and CRL strings are opaque. A nil offset leaves the rules that need it unjudged."
	| policy count timestamped |
	cursor bytes size > 1048576 ifTrue: [ self fail: 'out_of_range' ].
	cursor requireArray: 4.
	policy := (self class on: (self octetsOfSize: nil) registry: registry reader: reader) statementAt: headerOffset.
	count := cursor readHead: 4.
	count = policy ifFalse: [ self fail: 'inconsistent_counts' ].
	count timesRepeat: [ self bytes ].
	timestamped := self option: [ self bytes ].
	timestamped = (policy = 2) ifFalse: [ self fail: 'forbidden_combination' ].
	count := cursor readHead: 4.
	count > 16 ifTrue: [ self fail: 'out_of_range' ].
	(policy = 1 and: [ count > 0 ]) ifTrue: [ self fail: 'inconsistent_counts' ].
	count timesRepeat: [ self bytes ].
	cursor requireEnd
]

{ #category : #certification }
GtsV2MetadataGrammar >> statementAt: headerOffset [
	"The statement of a certification whose carrier header stands at an offset. Answers its policy, which is also the number of its hash and signer rows (P11 section 2)."
	| revision policy sequence prefix |
	cursor requireArray: 10.
	self text = 'gts2 certification' asByteArray ifFalse: [ self fail: 'forbidden_combination' ].
	revision := self uint.
	(revision > 1 and: [ registry > reader ]) ifTrue: [ GtsV2UnknownContentCode signal ].
	revision = 1 ifFalse: [ self fail: 'out_of_range' ].
	policy := self code: 2.
	self octetsOfSize: 32.
	self textUpTo: 255.
	sequence := self uintFrom: 1 to: nil.
	(self option: [ self previousCarrierBefore: headerOffset ]) = (sequence > 1)
		ifFalse: [ self fail: 'forbidden_combination' ].
	prefix := self uint.
	(headerOffset isNil or: [ prefix = headerOffset ]) ifFalse: [ self fail: 'inconsistent_counts' ].
	2 timesRepeat: [ self rowsFor: policy ].
	cursor requireEnd.
	(policy = 1 and: [ sequence > 1 ]) ifTrue: [ self fail: 'forbidden_combination' ].
	^ policy
]

{ #category : #certification }
GtsV2MetadataGrammar >> previousCarrierBefore: headerOffset [
	| offset length |
	cursor requireArray: 4.
	offset := self uint.
	length := self uintFrom: 1 to: nil.
	(headerOffset notNil and: [ offset + length > headerOffset ]) ifTrue: [ self fail: 'out_of_range' ].
	2 timesRepeat: [ self octetsOfSize: 64 ]
]

{ #category : #certification }
GtsV2MetadataGrammar >> rowsFor: policy [
	"The rows [code, 64 octets] of the hashes or the signers: exactly the codes from 1 to the policy, in order (P11 section 2). The count precedes the rows, and the order of the rows their comparison with the policy."
	| codes |
	(cursor readHead: 4) = policy ifFalse: [ self fail: 'inconsistent_counts' ].
	codes := OrderedCollection new.
	policy timesRepeat: [
		| code |
		cursor requireArray: 2.
		code := self code: 2.
		(codes notEmpty and: [ code <= codes last ]) ifTrue: [ self fail: 'unordered_or_repeated' ].
		codes add: code.
		self octetsOfSize: 64 ].
	codes asArray = (1 to: policy) asArray ifFalse: [ self fail: 'forbidden_combination' ]
]
