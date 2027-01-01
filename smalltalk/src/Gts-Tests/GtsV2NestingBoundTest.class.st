"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2NestingBoundTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #accessing }
GtsV2NestingBoundTest >> defaultTimeLimit [
	^ 30 minutes
]

{ #category : #outcomes }
GtsV2NestingBoundTest >> depth [
	"exceeds_capacity with nesting_depth, as { finding code. reason code }."
	^ #(20 100)
]

{ #category : #outcomes }
GtsV2NestingBoundTest >> malformed: reason [
	"The outcome { findings. payload state. opaque reason, or 0 for a frame that is not opaque } of a verified payload with one malformed_value."
	^ { { { 7. reason } }. 1. 2 }
]

{ #category : #outcomes }
GtsV2NestingBoundTest >> refused [
	^ { { self depth }. 3. 7 }
]

{ #category : #outcomes }
GtsV2NestingBoundTest >> folded [
	^ #(#() 1 0)
]

{ #category : #outcomes }
GtsV2NestingBoundTest >> stopped [
	^ #(#() 1 5)
]

{ #category : #building }
GtsV2NestingBoundTest >> bytes: hex [
	^ GtsHex decode: hex
]

{ #category : #building }
GtsV2NestingBoundTest >> zero [
	"The encoding of a digest of zero bytes."
	^ #[88 32], (ByteArray new: 32)
]

{ #category : #building }
GtsV2NestingBoundTest >> chain: levels [
	"Arrays around a scalar, which stands that many levels below the first item."
	^ (ByteArray new: levels withAll: 129), #[0]
]

{ #category : #building }
GtsV2NestingBoundTest >> deepBindings [
	"One binding of a triple nested through its objects, whose deepest item stands at depth 1025."
	| triple |
	triple := self bytes: '820383820100820100'.
	^ ByteArray streamContents: [ :stream |
		stream nextPutAll: #[129 130].
		510 timesRepeat: [ stream nextPutAll: triple ].
		stream nextPutAll: #[130 2 130]; nextPutAll: self zero; nextPutAll: #[65 98 130 2]; nextPutAll: self zero ]
]

{ #category : #building }
GtsV2NestingBoundTest >> oneQuad [
	^ self bytes: '8481828101018182020181018101'
]

{ #category : #building }
GtsV2NestingBoundTest >> shallowRows [
	"A quads payload whose first run of the graph column is an array of one item, followed by an item at depth 1025."
	^ #[132 129 128], (self chain: 1023), #[128 128]
]

{ #category : #building }
GtsV2NestingBoundTest >> newerRows [
	"A quads payload whose graph tag no registered version holds, followed by an item deeper than the bound."
	^ #[132 129 130 129 9], (self chain: 1023), #[128 128]
]

{ #category : #building }
GtsV2NestingBoundTest >> frame: kind content: content payload: payload [
	"The parts of a frame. An absent flag, length or storage is the one that the type and the payload require."
	^ Dictionary new
		at: #kind put: kind;
		at: #content put: content;
		at: #payload put: payload;
		yourself
]

{ #category : #building }
GtsV2NestingBoundTest >> frame: frame with: associations [
	| copy |
	copy := frame copy.
	associations do: [ :each | copy add: each ].
	^ copy
]

{ #category : #building }
GtsV2NestingBoundTest >> quad [
	^ self frame: 2 content: #[130 1 1] payload: self oneQuad
]

{ #category : #building }
GtsV2NestingBoundTest >> stop [
	"A critical quads frame with a row order of a later registry version, which stops the fold in a segment of version 4."
	^ self frame: 2 content: #[130 9 1] payload: self oneQuad
]

{ #category : #building }
GtsV2NestingBoundTest >> keys [
	^ self frame: 17 content: #[130 1 0]
		payload: #[130 129 131 88 32], (ByteArray new: 32 withAll: 1), #[1 64 128]
]

{ #category : #building }
GtsV2NestingBoundTest >> statePage [
	^ self frame: 23 content: #[134 1], self zero, #[130 130 2], self zero, #[1 0 0 9] payload: (ByteArray new: 9)
]

{ #category : #building }
GtsV2NestingBoundTest >> header: version [
	^ #[135 1 2], { version } asByteArray, #[1 129 1 129 1 129 1]
]

{ #category : #building }
GtsV2NestingBoundTest >> identifierOf: header [
	^ GtsBlake3 deriveWith: 'gts2 header' bytes: header
]

{ #category : #building }
GtsV2NestingBoundTest >> head: major argument: argument [
	| head |
	head := GtsCborWriter encode: argument.
	head at: 1 put: head first + (major * 32).
	^ head
]

{ #category : #building }
GtsV2NestingBoundTest >> append: frame after: predecessor on: stream [
	"Write the frame item and answer the identifier computed after the predecessor. A broken frame stores another one."
	| kind payload fields computed |
	kind := frame at: #kind.
	payload := frame at: #payload.
	fields := (GtsCborWriter encode: kind),
		(GtsCborWriter encode: (frame at: #critical ifAbsent: [ kind < 14 or: [ kind = 18 ] ])),
		(GtsCborWriter encode: (frame at: #transparent ifAbsent: [ #(16 23) includes: kind ])),
		(frame at: #content),
		(frame at: #length ifAbsent: [ GtsCborWriter encode: payload size ]),
		(GtsCborWriter encode: (frame at: #digest ifAbsent: [ GtsBlake3 deriveWith: 'gts2 payload' bytes: payload ])).
	computed := GtsBlake3 deriveWith: 'gts2 frame' prefix: #[135 88 32], predecessor bytes: fields from: 1 to: fields size + 1.
	stream nextPutAll: #[139 2]; nextPutAll: fields.
	frame at: #target
		ifPresent: [ :target | stream nextPutAll: #[130 3]; nextPut: target; nextPut: 64 ]
		ifAbsent: [
			stream nextPutAll: (frame at: #storage ifAbsent: [ #[129 1], (GtsCborWriter encode: payload) ]) ].
	stream nextPutAll: #[88 32].
	(frame includesKey: #broken)
		ifTrue: [ stream nextPut: (computed first bitXor: 1); nextPutAll: computed allButFirst ]
		ifFalse: [ stream nextPutAll: computed ].
	stream nextPutAll: (frame at: #signatures ifAbsent: [ #[128] ]).
	^ computed
]

{ #category : #building }
GtsV2NestingBoundTest >> segment: version frames: frames [
	"A segment of the registry version whose frames each link to the identifier computed for the frame before."
	^ ByteArray streamContents: [ :stream |
		| header previous |
		header := self header: version.
		stream nextPutAll: header.
		previous := self identifierOf: header.
		frames do: [ :frame | previous := self append: frame after: previous on: stream ] ]
]

{ #category : #building }
GtsV2NestingBoundTest >> sealedFrame: record ordinal: ordinal version: version [
	"The sealed frame that holds the inner record under the key of the keys frame."
	| h0 plain seed aead commit associated tag |
	h0 := self identifierOf: (self header: version).
	plain := record, (ByteArray new: (GtsV2SealedTyped padme: record size) - record size).
	seed := GtsV2SealedHash hkdfExtractSalt: (ByteArray new: 32) input: (ByteArray new: 32 withAll: 2).
	aead := GtsV2SealedHash hkdfExpand: seed info: #[130 1 1] length: 32.
	commit := GtsV2SealedHash hkdfExpand: seed info: #[130 1 2] length: 32.
	associated := GtsCborWriter encode: { h0. ByteArray new: 32 withAll: 1. #[]. 0. ordinal }.
	tag := GtsV2SealedHash hmacSha256Key: commit message: associated, plain.
	^ self frame: 18 content: (GtsCborWriter encode: { 0. ordinal. tag })
		payload: (GtsV2AesGcmSiv encrypt: plain key: aead nonce: (tag first: 12) additionalData: associated)
]

{ #category : #building }
GtsV2NestingBoundTest >> sealed: version inner: records after: frames [
	"A keys frame, a sealed frame of each inner record and the frames after them."
	^ self segment: version frames: { self keys },
		(records withIndexCollect: [ :record :ordinal | self sealedFrame: record ordinal: ordinal version: version ]),
		frames
]

{ #category : #building }
GtsV2NestingBoundTest >> inner: type content: content payload: payload [
	"The record of an inner frame with plain storage."
	^ #[134], { type } asByteArray, content, (GtsCborWriter encode: payload size),
		(GtsCborWriter encode: (GtsBlake3 deriveWith: 'gts2 payload' bytes: payload)), #[129 1], (GtsCborWriter encode: payload)
]

{ #category : #building }
GtsV2NestingBoundTest >> parityOf: version anchor: anchor [
	"A parity frame of the first byte of a segment whose table holds, which is what a whole read needs to resume at it (P5 7.2, step 6)."
	| shard lists table |
	shard := #[80], (ByteArray new: 16).
	lists := #[129], shard, #[132], shard, shard, shard, shard.
	table := #[131 88 32], (self identifierOf: (self header: version)), lists.
	^ self frame: 16
		content: #[133 1 0 1 88 32], anchor, #[88 32], (GtsBlake3 deriveWith: 'gts2 parity table' bytes: table)
		payload: #[131], lists, #[89 1 0], (ByteArray new: 256)
]

{ #category : #reading }
GtsV2NestingBoundTest >> read: data reader: reader access: access limits: limits [
	"The last segment of the read result."
	| record read |
	record := Dictionary new.
	record at: 'access' put: access.
	limits do: [ :each | record add: each ].
	read := GtsV2ContentRead on: data.
	read capacity: (GtsV2ReadCapacity fromDictionary: record).
	read readers: 2 registryVersion: reader.
	reader > 1 ifTrue: [
		read sealingSegmentKeys: { { ByteArray new: 32 withAll: 1. ByteArray new: 32 withAll: 2 } } recipientKeys: #() ].
	^ (read result seventh at: 2) last
]

{ #category : #reading }
GtsV2NestingBoundTest >> outcomeOf: frame [
	"{ findings as { code. reason or 0 }. payload state. opaque reason or 0 }. The uncommitted tail, the terms that no frame defines and the signatures without a trusted key are left out. A depth finding states the extent of the item of the frame and the refused depth."
	| findings |
	findings := (frame at: 11) reject: [ :finding | #(17 22 23 41) includes: finding first ].
	^ { (findings collect: [ :finding |
			| reason |
			reason := finding second size = 2 ifTrue: [ finding second second ] ifFalse: [ 0 ].
			{ finding first. reason } = self depth ifTrue: [
				self assert: (finding copyFrom: 5 to: 7) equals: { { 2. frame second }. { 2. frame third }. #(2 1025) } ].
			{ finding first. reason } ]) asArray.
		frame sixth first.
		(frame ninth size = 2 ifTrue: [ frame ninth second ] ifFalse: [ 0 ]) }
]

{ #category : #reading }
GtsV2NestingBoundTest >> assert: data reader: reader limits: limits at: index gives: expected label: label [
	"Both accesses give the frame at the one-based index the outcome."
	#('whole' 'forward') do: [ :access |
		| found |
		found := self outcomeOf: (((self read: data reader: reader access: access limits: limits) at: 17) at: index).
		self assert: found = expected
			description: label, ' (', access, '): ', found printString, ' expected ', expected printString ]
]

{ #category : #reading }
GtsV2NestingBoundTest >> assert: data at: index gives: expected label: label [
	self assert: data reader: 3 limits: #() at: index gives: expected label: label
]

{ #category : #tests }
GtsV2NestingBoundTest >> testATypedFailureBeforeTheRefusalPointStands [
	"P1 6.3a: a failure of the content record or of the payload that the bytes before the first item at depth 1025 decide stands, and the frame has no depth finding."
	| deep base recipe scheme terms |
	deep := self chain: 1023.
	base := self bytes: '8407818201010101'.
	recipe := #[132], self zero, #[5 130 3 0 1].
	scheme := #[134 0 129 1 130 1], self zero, #[1 9 1].
	{
		{ 3. 1. base. #[130 129 128], deep. 9 }.
		{ 4. 1. base. #[130 129 130 9], deep, #[128]. 9 }.
		{ 3. 3. #[130 1 1]. #[131 129 128], deep, #[128]. 5 }.
		{ 3. 5. #[129 1]. #[129 130 96], deep. 4 }.
		{ 3. 10. recipe. #[129], deep. 7 }.
		{ 3. 13. #[130 1 0]. #[130 129 128], deep. 5 }.
		{ 4. 19. #[128]. #[130 4], deep. 7 }.
		{ 3. 19. #[128]. #[130 1 130 160], deep. 4 }.
		{ 3. 22. #[130 0 1]. #[129], (self chain: 1100). 6 }.
		{ 3. 24. #[129 2]. #[129], deep. 6 }.
		{ 3. 24. #[129 1]. #[143], deep. 4 }.
		{ 3. 25. scheme. #[129], deep. 7 }.
		{ 3. 17. #[130 1 0]. #[130 129], (self chain: 1100). 5 }.
		{ 4. 17. #[130 1 0]. #[130 129 131], self zero, #[9], deep, #[128]. 4 }.
		{ 3. 2. #[130 1 1]. self oneQuad, (self chain: 1024). 5 }
	} do: [ :row |
		self
			assert: (self segment: row first frames: { self frame: row second content: row third payload: row fourth })
			at: 1
			gives: (self malformed: row fifth)
			label: 'type ', row second printString, ' content ', row third hex ].
	"The ids of a terms frame that is not folded stay reserved."
	terms := {
		self frame: 1 content: (self bytes: '8400818201010101') payload: #[130 129 128], (self chain: 1100).
		self frame: 1 content: (self bytes: '8401818201010101') payload: (self bytes: '82818401810081054575726e3a6180') }.
	self assert: (self segment: 3 frames: terms) at: 2 gives: self folded label: 'reserved ids'.
	"An index is judged after the fold has stopped."
	self
		assert: (self segment: 4 frames: { self stop. self frame: 15 content: #[130 1], self zero payload: #[134 129 128], deep })
		at: 2 gives: (self malformed: 5) label: 'index after a stop'
]

{ #category : #tests }
GtsV2NestingBoundTest >> testALaterCodeIsReadPastInAnIndexAfterAStop [
	"P2-62, P5 4.3 and P1 6.3a: after the end of the fold a type or a graph tag of a later version in an index is read past with the fields of the tag, so the empty graph directory entry before the item at depth 1025 stands as wrong_length. An item at that depth in a field of the tag is refused."
	| deep unknownType laterType laterGraph deepField refused |
	deep := self chain: 1023.
	"One type run of type code 99, then a graph directory of one entry without a field."
	laterType := #[129 130 24 99 1 129 128], deep.
	"No type run, then a graph directory of an entry whose graph has tag 3 and an entry without a field."
	laterGraph := #[128 130 130 130 3 0 128 128], deep.
	"The same with a second field of the tag, which holds the deep item."
	deepField := #[128 130 130 131 3 0], (self chain: 1020), #[128 128 128].
	refused := { { self depth }. 3. 5 }.
	unknownType := self frame: (self frame: 30 content: #[128] payload: #[128]) with: { #critical -> true }.
	{ unknownType. self stop } doWithIndex: [ :stop :number |
		{
			{ 15. #[134], laterType, #[128 128 128]. self malformed: 5 }.
			{ 21. #[132], laterType, #[128]. self malformed: 5 }.
			{ 15. #[134], laterGraph, #[128 128 128]. self malformed: 5 }.
			{ 21. #[132], laterGraph, #[128]. self malformed: 5 }.
			{ 15. #[134], deepField, #[128 128 128]. refused }.
			{ 21. #[132], deepField, #[128]. refused }
		} doWithIndex: [ :row :case |
			self
				assert: (self segment: 4 frames: { stop. self frame: row first content: #[130 1], self zero payload: row second })
				at: 2
				gives: row third
				label: 'index case ', case printString, ' after stop ', number printString ] ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testTheClaimsOfAnIndexWithALaterGraphTagAreComparedAfterAStop [
	"P2-62 and P5 4.3: after the end of the fold an index whose graph directory has a graph tag of a later version is not malformed, and its claims are compared. The fields of the tag are read past. Under the access forward the directory is not compared (P7 R19), so the whole read alone is asserted."
	| claims statistics |
	claims := { #(#(18 17) #(18 18) #(18 22)). 1. 5 }.
	statistics := #[132 0 0 0 128].
	{
		{ 15. #[134 128 129 130 130 3 0 128], statistics, self zero, #[129 1 128] }.
		{ 21. #[132 128 129 130 130 3 0 128], self zero, #[128] }.
		{ 21. #[132 128 129 130 131 3 129 0 65 0 128], self zero, #[128] }
	} doWithIndex: [ :row :number |
		| data found |
		data := self segment: 4 frames: { self stop. self frame: row first content: #[130 1], self zero payload: row second }.
		found := self outcomeOf: (((self read: data reader: 3 access: 'whole' limits: #()) at: 17) at: 2).
		self assert: found = claims
			description: 'claims ', number printString, ': ', found printString, ' expected ', claims printString ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testTheRefusalStandsWithoutAnEarlierFailure [
	"P1 6.3a and P1 2.7: the reader's version decides, whatever the version of the segment; a value of a later version is no failure; the content of a frame with a broken link or a malformed envelope, or after a stop, is not judged."
	| deep unjudgedKeys |
	deep := self chain: 1023.
	unjudgedKeys := self frame: 17 content: #[130 1 0] payload: #[130 129], (self chain: 1100).
	{
		{ 1. 1. { self frame: 6 content: #[129 1] payload: self deepBindings }. self refused }.
		{ 2. 1. { self frame: 6 content: #[129 1] payload: self deepBindings }. self refused }.
		{ 3. 1. { self frame: 19 content: #[128] payload: #[130 1], deep }. self refused }.
		{ 4. 1. { self frame: 2 content: #[130 1 1] payload: self newerRows }. self refused }.
		{ 4. 1. { self frame: 2 content: #[130 9 1] payload: self shallowRows }. self refused }.
		{ 4. 1. { self frame: 24 content: #[129 2] payload: #[129], deep }. self refused }.
		{ 4. 2. { self quad. self frame: 22 content: #[130 0 1] payload: #[129 131 9 1], (self chain: 1022) }. self refused }.
		{ 3. 1. { self frame: unjudgedKeys with: { #broken -> true } }. { { #(11 0). self depth }. 3. 6 } }.
		{ 3. 1. { self frame: (self frame: 26 content: (self bytes: '850101010001') payload: (self chain: 1024)) with: { #broken -> true } }.
			{ { #(11 0). self depth }. 3. 6 } }.
		{ 3. 1. { self frame: (self frame: 2 content: #[130 1 1] payload: self shallowRows) with: { #critical -> false } }.
			{ { #(7 10). self depth }. 3. 2 } }.
		{ 3. 1. { self frame: (self frame: 17 content: #[130 1 0] payload: #[129], (self chain: 1024)) with: { #critical -> true } }.
			{ { #(7 10). self depth }. 3. 2 } }.
		{ 4. 2. { self stop. self frame: 2 content: #[130 1 1] payload: self shallowRows }. { { self depth }. 3. 5 } }.
		{ 4. 2. { self stop. self frame: 17 content: #[130 0 0] payload: #[130 129], (self chain: 1100) }. { { self depth }. 3. 5 } }.
		{ 4. 2. { self stop. self frame: 26 content: (self bytes: '850101010001') payload: (self chain: 1024) }. { { self depth }. 3. 5 } }
	} doWithIndex: [ :row :number |
		self assert: (self segment: row first frames: row third) at: row second gives: row fourth
			label: 'refusal ', number printString ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testAReaderBelowVersionThreeAppliesNoBound [
	"P1 6.3a: the bound belongs to a reader of registry version 3 or later."
	#(#(1 1) #(1 2) #(2 2)) do: [ :pair |
		self
			assert: (self segment: pair first frames: { self frame: 6 content: #[129 1] payload: self deepBindings })
			reader: pair second limits: #() at: 1 gives: self folded
			label: 'segment ', pair first printString, ' reader ', pair second printString ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testACertificationIsJudgedInTheOrderOfItsBytes [
	"P11 1.1: the placement and the 1 MiB limit stand before the grammar, whose first violation in the order of the bytes stands before a refusal."
	| first deep certified |
	first := self segment: 3 frames: { self quad }.
	deep := ByteArray new: 1100 withAll: 129.
	certified := [ :payload | first, (self segment: 3 frames: { self frame: 20 content: #[128] payload: payload }) ].
	{ #[0]. #[160]. #[246]. #[24 1] } do: [ :tail |
		self assert: (certified value: deep, tail) at: 1 gives: (self malformed: 5) label: 'tail ', tail hex ].
	self assert: (certified value: (self bytes: '8400a081018000')) at: 1 gives: (self malformed: 4) label: 'statement'.
	self assert: (certified value: (ByteArray new: 1048577)) at: 1 gives: (self malformed: 6) label: 'size'.
	self assert: (self segment: 3 frames: { self frame: 20 content: #[128] payload: deep, #[0] })
		at: 1 gives: (self malformed: 10) label: 'placement'
]

{ #category : #tests }
GtsV2NestingBoundTest >> testTheKindOfASummaryEntryIsReadBeforeItsLength [
	"P1-9 and P5 4.5."
	| entry |
	entry := (self bytes: '830201840801480000000000000000'), #[65 0].
	{
		{ 4. (self bytes: '81820900'). #(#(#(5 2)) 1 3) }.
		{ 3. (self bytes: '81820900'). self malformed: 7 }.
		{ 3. (self bytes: '8183090180'). self malformed: 7 }.
		{ 3. (self bytes: '81820100'). self malformed: 5 }.
		{ 3. #[129 128]. self malformed: 5 }.
		{ 3. #[130], entry, entry. self malformed: 8 }.
		{ 3. #[129], entry. #(#() 1 0) }
	} do: [ :row |
		self
			assert: (self segment: row first frames: { self quad. self frame: 22 content: #[130 0 1] payload: row second })
			at: 2 gives: row third label: row second hex ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testTheOptionTagOfAStringIndexMember [
	"P1 5.1 and P2-62: the link of a string index holds whatever its option tag is. In a segment above the reader's version a tag of 3 or more is a value of a later version, and the refusal for depth stands over it."
	#(3 4) do: [ :version |
		{ #[129 0]. #[130 0 0]. #[129 3]. #[131 3 0 0] } do: [ :tag |
			{ self chain: 1101. #[128] } do: [ :payload |
				| data expected |
				data := self segment: version frames: {
					self frame: 25 content: #[134 0], tag, #[130 1], self zero, #[1 1 1] payload: payload }.
				expected := (version = 3 or: [ tag second = 0 ])
					ifTrue: [ self malformed: 7 ]
					ifFalse: [ payload size = 1 ifTrue: [ #(#(#(5 2)) 1 3) ] ifFalse: [ self refused ] ].
				self assert: data at: 1 gives: expected
					label: 'version ', version printString, ' tag ', tag hex, ' size ', payload size printString.
				self assert: (((self read: data reader: 3 access: 'whole' limits: #()) at: 17) first at: 5) equals: 1 ] ] ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testAReferenceHasTheFinalOutcomeOfItsTarget [
	"P1-40c and P1 5.2."
	| pair data healed |
	pair := [ :target | self segment: 3 frames: { target. self frame: target with: { #target -> 0 } } ].
	data := pair value: (self frame: 6 content: #[129 1] payload: self deepBindings).
	self assert: data at: 1 gives: self refused label: 'refused target'.
	self assert: data at: 2 gives: #(#() 3 7) label: 'reference to a refused target'.
	data := pair value: (self frame: 2 content: #[130 1 1] payload: self shallowRows).
	#(1 2) do: [ :at | self assert: data at: at gives: (self malformed: 5) label: 'malformed target' ].
	data := pair value: (self frame: 1 content: (self bytes: '8400818201010101') payload: #[130 129 130 9], (self chain: 1023), #[128]).
	self assert: data at: 1 gives: (self malformed: 7) label: 'terms'.
	self assert: data at: 2 gives: (self malformed: 9) label: 'the id base of the reference is its own'.
	healed := self frame: (self frame: 2 content: #[130 1 1] payload: self shallowRows) with: { #broken -> true }.
	self assert: (self segment: 3 frames: { healed. self quad }) at: 1 gives: #(#(#(12 0) #(7 5)) 1 2) label: 'healed'
]

{ #category : #tests }
GtsV2NestingBoundTest >> testAReferenceRunsTheStepsBeforeTheLookup [
	"P1-40c and P1 5.4: the total and the lookup of a reference decide before the refusal of its target; the length and the digest after it."
	| deep to missing data limits rows newer malformedTarget |
	deep := self frame: 6 content: #[129 1] payload: self deepBindings.
	to := [ :target :frame | self frame: frame with: { #target -> target } ].
	missing := #(#(#(13 103)) 2 1).
	data := self segment: 3 frames: { deep. to value: 0 value: deep }.
	limits := { 'decoded_bytes_per_read' -> (self deepBindings size + 1) }.
	self assert: data reader: 3 limits: limits at: 1 gives: self refused label: 'target before the total'.
	self assert: data reader: 3 limits: limits at: 2 gives: #(#(#(20 86)) 3 7) label: 'total of the reference'.
	self
		assert: (self segment: 3 frames: { deep. self frame: (to value: 0 value: deep) with: { #kind -> 7 } })
		at: 2 gives: missing label: 'target of another type'.
	malformedTarget := self frame: deep with: { #critical -> false }.
	self assert: (self segment: 3 frames: { malformedTarget. to value: 0 value: deep }) at: 2 gives: missing label: 'malformed target'.
	self
		assert: (self segment: 3 frames: { deep. to value: 0 value: deep. to value: 1 value: deep })
		at: 3 gives: missing label: 'target that is a reference'.
	rows := self frame: 2 content: #[130 1 1] payload: self shallowRows.
	{ self shallowRows, #[0]. self shallowRows allButLast, #[129] } do: [ :payload |
		data := self segment: 4 frames: { self stop. rows. self frame: (to value: 1 value: rows) with: { #payload -> payload } }.
		self assert: data at: 3 gives: #(#() 3 5) label: 'reference of another length or digest'.
		self assert: ((self read: data reader: 3 access: 'whole' limits: #()) at: 9) equals: 2.
		data := self segment: 3 frames: { rows. self frame: (to value: 0 value: rows) with: { #payload -> payload } }.
		self assert: data at: 2
			gives: { { { 13. payload size = self shallowRows size ifTrue: [ 12 ] ifFalse: [ 13 ] } }. 2. 1 }
			label: 'reference to a target that is not refused' ].
	newer := self frame: self quad with: { #storage -> #[130 9 0 64] }.
	data := self segment: 4 frames: { newer. to value: 0 value: self quad }.
	self assert: data at: 1 gives: #(#(#(5 1)) 3 8) label: 'codec of the target'.
	self assert: data at: 2 gives: #(#() 3 8) label: 'codec of the reference'.
	data := self segment: 3 frames: { deep. to value: 0 value: deep }.
	limits := { 'stored_bytes_per_frame' -> (self deepBindings size - 1) }.
	self assert: data reader: 3 limits: limits at: 1 gives: #(#(#(20 31)) 3 7) label: 'size of the target'.
	self assert: data reader: 3 limits: limits at: 2 gives: #(#() 3 7) label: 'size of the reference'
]

{ #category : #tests }
GtsV2NestingBoundTest >> testACriticalFrameOfUnknownTypeStopsTheFold [
	"P1 3.3, P2-59 and P7 1.4: the stop stands whatever else the envelope breaks, and unsupported_critical, of the step ITEMS, comes before the findings of the later steps."
	| unknown sound |
	unknown := self frame: (self frame: 30 content: #[128] payload: #[]) with: { #critical -> true. #length -> #[96] }.
	sound := self frame: (self frame: 30 content: #[128] payload: #[128]) with: { #critical -> true }.
	{
		{ unknown. #(#(#(6 0) #(7 4)) 2 2). self stopped }.
		{ self frame: unknown with: { #critical -> false }. #(#(#(5 2) #(7 4)) 2 2). self folded }.
		{ self frame: sound with: { #broken -> true }. #(#(#(6 0) #(11 0)) 1 6). self stopped }.
		{ self frame: sound with: { #storage -> #[129 1 65 0] }. #(#(#(6 0) #(13 12)) 2 1). self stopped }
	} do: [ :row |
		| data |
		data := ByteArray streamContents: [ :stream |
			| previous |
			stream nextPutAll: (self header: 4).
			previous := self append: row first after: (self identifierOf: (self header: 4)) on: stream.
			"The next frame links to the stored identifier, so that a broken link does not heal."
			(row first includesKey: #broken) ifTrue: [ previous := previous copy at: 1 put: (previous first bitXor: 1); yourself ].
			self append: self quad after: previous on: stream ].
		self assert: data at: 1 gives: row second label: 'unknown type'.
		self assert: data at: 2 gives: row third label: 'after the unknown type' ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testANewerInnerTypeStopsTheFoldAtAHealedOrDetachedFrame [
	"P8-33 and P7 1.4."
	| newer data anchor frames |
	newer := self inner: 12 content: #[128] payload: #[128].
	data := self segment: 4 frames: {
		self keys.
		self frame: (self sealedFrame: newer ordinal: 1 version: 4) with: { #broken -> true }.
		self quad }.
	self assert: data at: 2 gives: #(#(#(12 0) #(6 0)) 1 4) label: 'healed'.
	self assert: data at: 3 gives: self stopped label: 'after a healed frame'.
	"A whole read resumes at the parity frame after a byte that begins no item; the next frame is detached."
	anchor := ByteArray new: 32 withAll: 9.
	data := (self sealed: 4 inner: { self inner: 2 content: #[130 1 1] payload: self oneQuad } after: #()), #[255],
		(ByteArray streamContents: [ :stream |
			| previous |
			self append: (self parityOf: 4 anchor: anchor) after: anchor on: stream.
			previous := self append: (self sealedFrame: newer ordinal: 2 version: 4) after: anchor on: stream.
			self append: self quad after: previous on: stream ]).
	frames := (self read: data reader: 3 access: 'whole' limits: #()) at: 17.
	self assert: frames size equals: 5.
	self assert: (self outcomeOf: (frames at: 4)) equals: #(#(#(6 0)) 1 4).
	self assert: (self outcomeOf: (frames at: 5)) equals: self stopped
]

{ #category : #tests }
GtsV2NestingBoundTest >> testAClearStopLeavesTheLaterSealedFramesClosed [
	"P8-33: after a clear frame has stopped the fold, no sealed frame is opened, so its inner payload is not refused for depth."
	| record data |
	record := self inner: 6 content: #[129 1] payload: self deepBindings.
	data := self segment: 4 frames: { self keys. self stop. self sealedFrame: record ordinal: 2 version: 4 }.
	self assert: data at: 3 gives: self stopped label: 'sealed frame after a clear stop'
]

{ #category : #tests }
GtsV2NestingBoundTest >> testOnlyTransparentFramesStandBetweenAKeysFrameAndItsSealedFrame [
	"P8-61: a damaged region and an offsets item break the layout as any other item does."
	| h0 anchor under region offsets page |
	h0 := self identifierOf: (self header: 3).
	anchor := ByteArray new: 32 withAll: 9.
	under := self sealedFrame: (self inner: 2 content: #[130 1 1] payload: self oneQuad) ordinal: 1 version: 3.
	region := (self segment: 3 frames: { self keys }), #[255], (ByteArray streamContents: [ :stream |
		self append: (self parityOf: 3 anchor: anchor) after: anchor on: stream.
		self append: under after: anchor on: stream ]).
	offsets := ByteArray streamContents: [ :stream |
		| previous keysSize |
		stream nextPutAll: (self header: 3).
		previous := self append: self keys after: h0 on: stream.
		keysSize := stream position - (self header: 3) size.
		stream nextPutAll: #[130 4 130]; nextPutAll: (GtsCborWriter encode: (self header: 3) size); nextPutAll: (GtsCborWriter encode: keysSize).
		self append: under after: previous on: stream ].
	page := ByteArray streamContents: [ :stream |
		| previous |
		stream nextPutAll: (self header: 3).
		previous := self append: self keys after: h0 on: stream.
		self append: self statePage after: previous on: stream.
		self append: under after: previous on: stream ].
	self assert: region at: 1 gives: (self malformed: 8) label: 'damaged region'.
	self assert: ((self read: region reader: 3 access: 'whole' limits: #()) at: 17) size equals: 3.
	self assert: offsets at: 1 gives: (self malformed: 8) label: 'offsets'.
	#(1 3) do: [ :at | self assert: page at: at gives: self folded label: 'transparent frame' ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testATransparentFrameLeavesTheIntegrityAlone [
	"P7 1.3 and P12-4: the content of a page with a broken link is not judged, and a name algorithm that no version registers is unregistered_value."
	| refused page |
	refused := self segment: 3 frames: {
		self frame: (self frame: 17 content: #[130 1 0] payload: #[129], (self chain: 1024)) with: { #transparent -> true } }.
	page := self segment: 3 frames: { self statePage }.
	self assert: refused at: 1 gives: { { #(7 10). self depth }. 3. 2 } label: 'transparent keys frame'.
	self assert: page at: 1 gives: (self malformed: 7) label: 'page pin'.
	self
		assert: (self segment: 3 frames: { self frame: self statePage with: { #broken -> true } })
		at: 1 gives: #(#(#(11 0)) 1 0) label: 'page with a broken link'.
	self assert: (self segment: 4 frames: { self statePage }) at: 1 gives: #(#(#(5 2)) 1 3) label: 'page pin of a later version'.
	{ refused. page } do: [ :data |
		#('whole' 'forward') do: [ :access |
			self assert: ((self read: data reader: 3 access: access limits: #()) at: 9) equals: 1 ] ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testASealedRecordIsARootJudgedInTheOrderOfItsBytes [
	"P8 7.2 step 8 and DEPTH, P8-31, P8-32, P8-33 and P8-66."
	| deep bindings |
	deep := self chain: 1100.
	bindings := #[134 6 129 1 1], self zero.
	{
		{ 3. 3. (self bytes: '8606821801818181'), deep. self malformed: 5 }.
		{ 4. 3. bindings, #[130 9 0], deep. self malformed: 4 }.
		{ 3. 3. bindings, #[130 3 0 64]. self malformed: 10 }.
		{ 2. 2. bindings, #[130 3 0 64]. self malformed: 7 }.
		{ 2. 3. #[134 11 128 0], self zero, #[129 1 64]. self malformed: 10 }.
		{ 2. 2. #[134 11 128 0], self zero, #[129 1 64]. self malformed: 7 }.
		{ 3. 3. #[134 11 128 1], self zero, #[130 2 1 65 0]. self malformed: 10 }.
		{ 4. 3. #[134 11 128 1], self zero, #[130 2 9 65 0]. self malformed: 10 }.
		{ 3. 3. #[134 6 129 1 0], self zero, #[130 2 1 64]. self malformed: 10 }.
		{ 2. 2. #[134 6 129 1 0], self zero, #[130 2 1 64]. self malformed: 10 }.
		{ 3. 3. #[134 6 129 1 0], self zero, #[130 2 1 64 1 1 1 1 1 1 1 1 1]. self malformed: 93 }.
		{ 3. 3. #[134 6 129 1]. self malformed: 5 }.
		{ 3. 3. #[134 6 129 1 28]. self malformed: 5 }.
		{ 4. 3. bindings, #[130 2 9 64]. #(#(#(5 1)) 3 8) }.
		{ 4. 3. bindings, #[130 9 0 64]. #(#(#(5 1)) 3 8) }.
		{ 4. 3. self inner: 12 content: (self chain: 1022) payload: #[128]. #(#(#(6 0)) 1 4) }.
		{ 4. 3. self inner: 12 content: (self chain: 1023) payload: #[128]. self refused }.
		{ 3. 3. self inner: 6 content: deep payload: #[128]. self malformed: 4 }
	} doWithIndex: [ :row :number |
		self assert: (self sealed: row first inner: { row third } after: #()) reader: row second limits: #() at: 2
			gives: row fourth label: 'record ', number printString ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testASealedPayloadIsARootOfItsOwn [
	"P8 7.2 step 10 and DEPTH."
	| deep limit terms failed next data plain damaged digest at |
	deep := self chain: 1100.
	limit := self chain: 1023.
	{
		{ 2. self inner: 6 content: #[129 1] payload: self deepBindings. self refused. 2 }.
		{ 3. self inner: 11 content: #[128] payload: #[130 1], limit. self refused. 2 }.
		{ 4. self inner: 2 content: #[130 1 1] payload: self newerRows. self refused. 2 }.
		{ 3. self inner: 6 content: #[129 2] payload: #[130 128], deep. self malformed: 5. 3 }.
		{ 4. self inner: 2 content: #[130 1 0] payload: self newerRows. self malformed: 6. 3 }.
		{ 4. self inner: 1 content: (self bytes: '8407818201010101') payload: #[130 129 128], deep. self malformed: 9. 3 }.
		{ 3. self inner: 10 content: #[130 0 1] payload: #[129], deep. self malformed: 5. 3 }.
		{ 3. self inner: 11 content: #[128] payload: #[130 1 128]. self folded. 1 }.
		{ 3. self inner: 11 content: #[128] payload: #[130 4], limit. self malformed: 7. 3 }
	} doWithIndex: [ :row :number |
		data := self sealed: row first inner: { row second } after: #().
		self assert: data at: 2 gives: row third label: 'inner payload ', number printString.
		self assert: ((self read: data reader: 3 access: 'whole' limits: #()) at: 9) equals: row fourth ].
	"A reader below version 3 opens the frame without a bound."
	self
		assert: (self sealed: 2 inner: { self inner: 6 content: #[129 1] payload: self deepBindings } after: #())
		reader: 2 limits: #() at: 2 gives: self folded label: 'earlier reader'.
	"A damaged inner payload is not judged for its depth."
	plain := self inner: 6 content: #[129 1] payload: self deepBindings.
	digest := GtsBlake3 deriveWith: 'gts2 payload' bytes: self deepBindings.
	at := plain indexOfSubCollection: digest startingAt: 1.
	damaged := plain copy replaceFrom: at to: at + 31 with: (ByteArray new: 32 withAll: 1) startingAt: 1; yourself.
	self assert: (self sealed: 3 inner: { damaged } after: #()) at: 2 gives: #(#(#(13 12)) 2 1) label: 'damaged'.
	"The ids of an inner terms frame that is not folded stay reserved, for a sealed frame and for a clear one."
	failed := self inner: 1 content: (self bytes: '8400818201010101') payload: #[130 129 128], deep.
	next := self bytes: '8401818201010101'.
	terms := self bytes: '82818401810081054575726e3a6180'.
	self assert: (self sealed: 3 inner: { failed. self inner: 1 content: next payload: terms } after: #())
		at: 3 gives: self folded label: 'sealed ids'.
	self assert: (self sealed: 3 inner: { failed } after: { self frame: 1 content: next payload: terms })
		at: 3 gives: self folded label: 'clear ids'
]

{ #category : #tests }
GtsV2NestingBoundTest >> testTheGrammarOfAnItemStandsBeforeTheBytesAfterIt [
	"P1 3.1, ORDER OF THE FIELD CHECKS: the entry of a value payload or a binding of the wrong type is judged before the byte after the one item of the payload."
	self
		assert: (self segment: 3 frames: { self frame: 11 content: #[131], self zero, #[4 1] payload: #[129 130 0 4 0] })
		at: 1 gives: (self malformed: 4) label: 'value'.
	self
		assert: (self segment: 3 frames: { self frame: 6 content: #[129 2] payload: #[130 96 24 1], (self chain: 1100) })
		at: 1 gives: (self malformed: 4) label: 'binding'.
	"A payload that ends within its item fails at its first violation."
	{
		{ 6. #[129 1]. #[129 130 96] }.
		{ 7. #[129 1]. #[129 96] }.
		{ 10. #[132], self zero, #[5 129 1 2]. #[130 130 96] }.
		{ 11. #[131], self zero, #[4 1]. #[129 130 96] }.
		{ 17. #[130 1 0]. #[130 129 131 96] }
	} do: [ :row |
		self
			assert: (self segment: 3 frames: { self frame: row first content: row second payload: row third })
			at: 1 gives: (self malformed: 4) label: 'torn payload of type ', row first printString ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testAPayloadThatIsNoCborRootKeepsTheReasonOfItsContent [
	"P1 6.3a: the payload of a blob and of an external blob is no CBOR root, so its bytes decide no reason."
	{
		{ 9. #[130], self zero, #[129 0]. #[1 2 3] }.
		{ 12. #[131 130 2 64 0 129 1]. #[] }
	} do: [ :row |
		self
			assert: (self segment: 3 frames: { self frame: row first content: row second payload: row third })
			at: 1 gives: (self malformed: 7) label: 'content of type ', row first printString ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testAnUnregisteredNameAlgorithmOfALaterVersionStopsTheFold [
	"P2-59, P2-62, P2-63 and P8-33: the name of an external blob, in a clear and in a sealed frame."
	| content data frame |
	content := [ :algorithm | #[131 130], { algorithm } asByteArray, self zero, #[1 129 1] ].
	data := self segment: 4 frames: { self frame: 12 content: (content value: 2) payload: #[]. self quad }.
	self assert: data at: 1 gives: #(#(#(6 0)) 1 4) label: 'clear'.
	self assert: data at: 2 gives: self stopped label: 'after the clear frame'.
	frame := ((self read: data reader: 3 access: 'whole' limits: #()) at: 17) first.
	self assert: (frame at: 11) first third equals: #(2 #(2 12)).
	data := self sealed: 4 inner: { self inner: 8 content: (content value: 2) payload: #[] } after: { self quad }.
	self assert: data at: 2 gives: #(#(#(6 0)) 1 4) label: 'sealed'.
	self assert: data at: 3 gives: self stopped label: 'after the sealed frame'.
	frame := ((self read: data reader: 3 access: 'whole' limits: #()) at: 17) second.
	self assert: (frame at: 11) first third equals: #(2 #(2 18)).
	#(#(4 0) #(3 0) #(3 2)) do: [ :pair | | external |
		external := content value: pair second.
		self assert: (self segment: pair first frames: { self frame: 12 content: external payload: #[] })
			at: 1 gives: (self malformed: 7) label: 'clear ', pair printString.
		self assert: (self sealed: pair first inner: { self inner: 8 content: external payload: #[] } after: #())
			at: 2 gives: (self malformed: 7) label: 'sealed ', pair printString ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testABrokenSealedFrameKeepsTheOutcomeOfItsPayloadCheck [
	"P1-65, P1-67, P8 7.2 step 1 and P8-38: the link and the payload check are separate, and neither needs a key."
	| sealed broken |
	sealed := self sealedFrame: (self inner: 6 content: #[129 1] payload: #[128]) ordinal: 1 version: 3.
	broken := self frame: sealed with: { #broken -> true }.
	self assert: (self segment: 3 frames: { self keys. broken }) at: 2 gives: #(#(#(11 0)) 1 6) label: 'verified'.
	self
		assert: (self segment: 3 frames: { self keys. self frame: broken with: { #digest -> (ByteArray new: 32) } })
		at: 2 gives: #(#(#(11 0) #(13 12)) 2 6) label: 'damaged'.
	"The check takes the stored bytes, whatever the storage field holds."
	self
		assert: (self segment: 3 frames: { self keys. self frame: broken with: { #storage -> (#[131 2 1 80], (ByteArray new: 16), #[64]) } })
		at: 2 gives: #(#(#(11 0) #(14 0) #(13 13)) 2 6) label: 'compressed'.
	self
		assert: (self segment: 3 frames: { self keys. broken })
		reader: 3 limits: { 'decoded_bytes_per_read' -> 60 }
		at: 2 gives: #(#(#(11 0) #(20 86)) 3 6) label: 'over capacity'
]

{ #category : #tests }
GtsV2NestingBoundTest >> testACompressedSealedFrameOfAVersionOneSegmentIsDecoded [
	"P2-57, P8-1 and P1 5.4 steps 3 to 7: in a version 1 segment the type 18 frame is no sealed frame, so its payload check follows its storage."
	| stored frame sound bad |
	stored := #[40 181 47 253 32 1 9 0 0 0].
	frame := self frame: 18 content: #[131 0 1 88 32], (ByteArray new: 32) payload: stored.
	frame := self frame: frame with: { #storage -> (#[131 2 1 80], (ByteArray new: 16), (GtsCborWriter encode: stored)) }.
	sound := self frame: frame with: { #length -> #[1]. #digest -> (GtsBlake3 deriveWith: 'gts2 payload' bytes: #[0]) }.
	bad := self frame: frame with: { #storage -> (#[131 2 1 80], (ByteArray new: 16), #[65 64]). #payload -> #[64] }.
	#(2 3) do: [ :reader |
		self assert: (self segment: 1 frames: { self keys. sound }) reader: reader limits: #() at: 2
			gives: #(#(#(7 10) #(14 0)) 1 2) label: 'sound, reader ', reader printString.
		self assert: (self segment: 1 frames: { self keys. bad }) reader: reader limits: #() at: 2
			gives: #(#(#(7 10) #(14 0)) 2 2) label: 'bad, reader ', reader printString ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testTheStorageAndSignaturesOfACertificationAreRulesOfTheEnvelope [
	"P11 1.1 and P1-9: plain storage and the empty signature list are judged whatever the link and the payload check give."
	| first signed compressed certified |
	first := self segment: 3 frames: { self quad }.
	signed := #signatures -> (#[129 131 2], self zero, #[64]).
	compressed := #storage -> (#[131 2 1 80], (ByteArray new: 16), #[71 40 181 47 253 32 1 0]).
	certified := [ :payload :parts |
		first, (self segment: 3 frames: { self frame: (self frame: 20 content: #[128] payload: payload) with: parts }) ].
	self assert: (certified value: #[0] value: { signed. #broken -> true })
		at: 1 gives: (self malformed: 10) label: 'signature, broken link'.
	self assert: (certified value: #[0] value: { compressed. #broken -> true })
		at: 1 gives: #(#(#(7 10) #(14 0) #(13 16)) 2 2) label: 'storage, broken link'.
	self assert: (certified value: #[0] value: { compressed })
		at: 1 gives: #(#(#(7 10) #(14 0) #(13 16)) 2 2) label: 'storage, damaged payload'.
	self assert: (certified value: #[0] value: { signed. #digest -> (ByteArray new: 32) })
		at: 1 gives: #(#(#(7 10) #(13 12)) 2 2) label: 'signature, damaged payload'.
	self assert: (certified value: (self chain: 1100) value: { signed })
		at: 1 gives: { { #(7 10). self depth }. 3. 2 } label: 'signature, deep payload'
]

{ #category : #tests }
GtsV2NestingBoundTest >> testAValueOfALaterVersionInAContentPayloadStopsTheFold [
	"P2-62 and P7 R11: the first outcome in the order of the bytes decides, and no frame is judged after the stop."
	{
		{ 6. #[129 1]. #[129 130 130 9 0], self zero }.
		{ 7. #[129 1]. #[129 130 9 0] }.
		{ 13. #[130 1 0]. #[130 129 131 9 0 0 64] }.
		{ 2. #[130 1 1]. #[132 129 130 129 9 1 128 128 128] }
	} do: [ :row |
		| data |
		data := self segment: 4 frames: {
			self frame: row first content: row second payload: row third.
			self frame: 2 content: #[130 1 1] payload: self oneQuad, #[0] }.
		self assert: data at: 1 gives: #(#(#(6 0)) 1 4) label: 'type ', row first printString.
		self assert: data at: 2 gives: self stopped label: 'rows after the stop' ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testSoundMetadataFramesPassTheirGrammar [
	"P11 1.1 and P12-9: the certification and the executable frames of the corpus have no finding."
	#( #('P11/archival-1.gts' 1 20) #('P12/wasm.gts' 0 24) ) do: [ :row |
		| data read frame |
		data := ('/workspace/vectors/v2/', row first) asFileReference binaryReadStreamDo: [ :stream | stream upToEnd ].
		read := GtsV2ContentRead on: data.
		read readers: 2 registryVersion: 3.
		frame := (((read result seventh second) at: row second + 1) at: 17)
			detect: [ :each | each fourth = { 2. row third } ].
		self assert: (self outcomeOf: frame) equals: self folded ]
]

{ #category : #tests }
GtsV2NestingBoundTest >> testAPinOfAnExecutableNamesAHashAlgorithmOfTheRegistry [
	"P1 2.7 and P2-62: a pin of an unknown hash algorithm is an unregistered value in a segment that the reader implements, and makes the frame one of an unknown type in a segment of a later version."
	| payload |
	payload := #[143 97 97 130 97 97 130 130 9 88 32], (ByteArray new: 32 withAll: 1), (ByteArray new: 14).
	{ 3 -> (self malformed: 7). 4 -> #(#(#(5 2)) 1 3) } do: [ :row |
		self assert: (self segment: row key frames: { self frame: 24 content: #[129 1] payload: payload })
			at: 1 gives: row value label: 'version ', row key printString ]
]
