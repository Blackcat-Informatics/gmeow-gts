"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateOperationTest,
	#superclass : #TestCase,
	#instVars : [ 'salts', 'ledger' ],
	#category : #'Gts-Tests'
}

{ #category : #accessing }
GtsV2StateOperationTest >> defaultTimeLimit [
	^ 10 minutes
]

{ #category : #private }
GtsV2StateOperationTest >> cases [
	"The cases of the description as an Array of { label. result }, in order."
	^ ((STONJSON fromString: '/workspace/vectors/v2/P12/state-operations.json' asFileReference contents) at: 'cases')
		collect: [ :each | { each at: 'label'. each at: 'result' } ]
]

{ #category : #private }
GtsV2StateOperationTest >> assertCases: labels [
	| failures |
	failures := OrderedCollection new.
	labels do: [ :label | | expected actual |
		expected := (self cases detect: [ :each | each first = label ]) second.
		actual := self outcomeOf: [ self perform: (self selectorOf: label) ].
		(self plain: expected) = (self plain: actual)
			ifFalse: [ failures add: label, ' expected ', expected printString, ' observed ', actual printString ] ].
	self assert: failures isEmpty description: (String streamContents: [ :stream | failures do: [ :each | stream nextPutAll: each; lf ] ])
]

{ #category : #private }
GtsV2StateOperationTest >> selectorOf: label [
	"The method of a case: page-limit is judged by casePageLimit."
	^ (String streamContents: [ :stream |
		stream nextPutAll: 'case'.
		(label substrings: '-') do: [ :part | stream nextPutAll: part capitalized ] ]) asSymbol
]

{ #category : #private }
GtsV2StateOperationTest >> plain: value [
	"Comparable collections: a dictionary as its associations in key order, a list as an Array and a symbol as a string."
	value isDictionary ifTrue: [
		^ ((value keys collect: [ :each | each asString ]) asArray sort: [ :a :b | a <= b ])
			collect: [ :name | { name. self plain: (value at: name) } ] ].
	value isSymbol ifTrue: [ ^ value asString ].
	(value isString or: [ value isCollection not ]) ifTrue: [ ^ value ].
	^ (value collect: [ :each | self plain: each ]) asArray
]

{ #category : #private }
GtsV2StateOperationTest >> outcomeOf: aBlock [
	"The value of the block, or the P12 label of the refusal it signals."
	^ aBlock on: Error do: [ :refusal |
		refusal class caseOf: {
			[ GtsV2StateInvalid ] -> [ 'invalid' ].
			[ GtsV2StateOverflow ] -> [ 'overflow' ].
			[ GtsV2StateIncomplete ] -> [ 'incomplete' ].
			[ GtsV2StateCapacity ] -> [ 'capacity' ].
			[ GtsV2StateOpaque ] -> [ 'opaque' ].
			[ GtsV2StateIo ] -> [ 'unavailable' ] }
			otherwise: [ refusal pass ] ]
]

{ #category : #private }
GtsV2StateOperationTest >> record: pairs [
	^ Dictionary newFrom: pairs
]

{ #category : #private }
GtsV2StateOperationTest >> meter [
	^ GtsV2StateMeter read: 1048576 write: 65536 hashed: 1048576 crypto: 1024
]

{ #category : #private }
GtsV2StateOperationTest >> nextSalt [
	salts := (salts ifNil: [ 0 ]) + 1.
	^ ByteArray new: 32 withAll: salts
]

{ #category : #private }
GtsV2StateOperationTest >> diskOf: layout [
	"A new working file of the layout at generation zero."
	^ GtsV2StateDisk on: (GtsV2StatePublication initialBytes: layout meter: self meter salt: [ self nextSalt ])
]

{ #category : #private }
GtsV2StateOperationTest >> crate [
	"{ layout. disk } of the clear crate."
	| layout |
	layout := GtsV2StateCrate new admit.
	^ { layout. self diskOf: layout }
]

{ #category : #private }
GtsV2StateOperationTest >> privateCrate [
	"{ layout. disk } of the private crate, whose ledger is kept."
	| layout |
	ledger := GtsV2StateCountingLedger new.
	layout := (GtsV2StateCrate new key: self protection) admit.
	^ { layout. self diskOf: layout }
]

{ #category : #private }
GtsV2StateOperationTest >> protection [
	^ GtsV2StateProtection keyId: (ByteArray new: 32 withAll: 32) secret: (ByteArray new: 32 withAll: 48) ledger: ledger
]

{ #category : #private }
GtsV2StateOperationTest >> exposure: value at: index [
	^ { 2. index. { 2. ByteArray with: (value bitAnd: 255) with: value // 256 } }
]

{ #category : #private }
GtsV2StateOperationTest >> request: changes of: layout expecting: generation id: id [
	^ self request: changes of: layout definition: layout definition expecting: generation id: id
]

{ #category : #private }
GtsV2StateOperationTest >> request: changes of: layout definition: definition expecting: generation id: id [
	^ GtsCborWriter encode: {
		layout release. definition record. generation. ByteArray new: 32 withAll: id.
		ByteArray new: 32 withAll: 97. ByteArray new: 32 withAll: 98. { 'changes'. changes } }
]

{ #category : #private }
GtsV2StateOperationTest >> update: layout [
	"The default update: exposure 7 to 46 minutes."
	^ self request: { self exposure: 46 at: 7 } of: layout expecting: 0 id: 105
]

{ #category : #private }
GtsV2StateOperationTest >> twoPageUpdate: layout [
	^ self request: { self exposure: 46 at: 7. self exposure: 17 at: 16 } of: layout expecting: 0 id: 105
]

{ #category : #private }
GtsV2StateOperationTest >> publish: request to: disk layout: layout [
	^ GtsV2StatePublication
		publish: disk layout: layout request: request meter: self meter
		authorize: [ :candidate | candidate = request ] dispatch: nil recoveryOnly: false salt: [ self nextSalt ]
]

{ #category : #private }
GtsV2StateOperationTest >> recover: disk layout: layout [
	^ GtsV2StatePublication recover: disk layout: layout meter: self meter freeze: false
]

{ #category : #private }
GtsV2StateOperationTest >> exposuresOf: disk layout: layout [
	"The generation and the exposures of the two pages."
	| state |
	state := self recover: disk layout: layout.
	^ self record: {
		'generation' -> state generation.
		'exposures' -> (#(7 16) collect: [ :index | (layout fields at: 2) decode: state image at: index ]) }
]

{ #category : #private }
GtsV2StateOperationTest >> presenceOf: value [
	^ value ifNil: [ 'absent' ] ifNotNil: [ 'present' ]
]

{ #category : #private }
GtsV2StateOperationTest >> unchanged: condition [
	^ condition ifTrue: [ 'unchanged' ] ifFalse: [ 'changed' ]
]

{ #category : #private }
GtsV2StateOperationTest >> unitDigestOf: image [
	^ GtsHex encode: (GtsBlake3 deriveWith: 'gts2 unit' bytes: image)
]

{ #category : #cases }
GtsV2StateOperationTest >> caseInitial [
	| layout image fields nonzero |
	layout := GtsV2StateCrate new admit.
	image := layout initial.
	fields := layout fields.
	self assert: (self unitDigestOf: image) equals: 'd81d6dd27f528e5529bd31351f843c29cb2887733b14559e859d147d461f2b18'.
	nonzero := (1 to: image size) select: [ :index | (image at: index) ~= 0 ].
	^ self record: {
		'length' -> image size.
		'nonzero_bytes' -> (nonzero collect: [ :index | { index - 1. image at: index } ]).
		'temperature_7' -> (self presenceOf: ((fields at: 1) decode: image at: 7)).
		'exposure_7' -> ((fields at: 2) decode: image at: 7) }
]

{ #category : #cases }
GtsV2StateOperationTest >> caseUpdate [
	"The release follows a segment with a parity stream, so the reader judges that stream, the closing index and the commit before and after."
	| parity crate layout disk before state segments |
	parity := '/workspace/vectors/v2/P5/parity-base.bin' asFileReference binaryReadStreamDo: [ :stream | stream upToEnd ].
	crate := GtsV2StateCrate new leading: parity; yourself.
	layout := crate admit.
	disk := self diskOf: layout.
	before := disk data copy.
	self assert: (self publish: (self update: layout) to: disk layout: layout) equals: { #committed. 1 }.
	state := self recover: disk layout: layout.
	self assert: (self unitDigestOf: state image) equals: 'd3c7d298ba4d3d9b06b9ceca9a8d15573fc9862aa3ce01225bda97eb2c9ac49a'.
	segments := { before. disk data } collect: [ :bytes | (self read: bytes registry: 3) second ].
	self assert: segments first size equals: 3.
	self assert: ((segments first first at: 17) anySatisfy: [ :frame | frame fourth = #(2 16) ]).
	self assert: ((segments first second at: 17) last at: 4) equals: #(2 21).
	^ self record: {
		'bytes_30_31' -> (GtsHex encode: (state image copyFrom: 31 to: 32)).
		'generation' -> state generation.
		'following_commit' -> (self unchanged: ((disk data endsWith: layout terminal)
			and: [ (segments first third at: 17) last = (segments second third at: 17) last ])).
		'immutable_index' -> (self unchanged: ((disk data beginsWith: layout prefix) and: [ segments first second = segments second second ])).
		'parity_stream' -> (self unchanged: ((disk data beginsWith: parity) and: [ segments first first = segments second first ])) }
]

{ #category : #cases }
GtsV2StateOperationTest >> casePresentZero [
	| crate layout image fields |
	crate := self crate.
	layout := crate first.
	fields := layout fields.
	self publish: (self request: { { 1. 7. { 2. #[0 0] } } } of: layout expecting: 0 id: 78) to: crate second layout: layout.
	image := (self recover: crate second layout: layout) image.
	^ self record: {
		'bytes_28_31' -> (GtsHex encode: (image copyFrom: 29 to: 32)).
		'byte_128' -> (image at: 129).
		'temperature_7' -> (self presenceOf: ((fields at: 1) decode: image at: 7)) }
]

{ #category : #private }
GtsV2StateOperationTest >> changeStatusTo: code [
	"{ image before. image after } of the change of status 257."
	| layout disk |
	layout := GtsV2StateCrate new beStatus; admit.
	disk := self diskOf: layout.
	[ self publish: (self request: { { 1. 257. { 2. ByteArray with: code } } } of: layout expecting: 0 id: 105) to: disk layout: layout ]
		ifCurtailed: [ self assert: disk written equals: 0 ].
	^ { layout. layout initial. (self recover: disk layout: layout) image }
]

{ #category : #cases }
GtsV2StateOperationTest >> casePacked [
	| images before after changed column bit |
	images := self changeStatusTo: 1.
	column := images first fields at: 1.
	before := images second.
	after := images third.
	changed := (1 to: before size) select: [ :index | (before at: index) ~= (after at: index) ].
	bit := column address: 257.
	self assert: changed first - 1 equals: bit // 8.
	^ self record: {
		'offset' -> (changed first - 1).
		'mask' -> (GtsHex encode: (ByteArray with: (((1 bitShift: column width) - 1) bitShift: bit \\ 8))).
		'before' -> (GtsHex encode: (ByteArray with: (before at: changed first))).
		'after' -> (GtsHex encode: (ByteArray with: (after at: changed first))).
		'other_bytes' -> (self unchanged: changed size = 1) }
]

{ #category : #cases }
GtsV2StateOperationTest >> caseEnum [
	^ self changeStatusTo: 2
]

{ #category : #cases }
GtsV2StateOperationTest >> caseUnknownField [
	| crate |
	crate := self crate.
	^ self publish: (self request: { { 3. 7. { 2. #[0 0] } } } of: crate first expecting: 0 id: 105) to: crate second layout: crate first
]

{ #category : #cases }
GtsV2StateOperationTest >> caseAlias [
	"The values of field 2 start at the first bit, where those of field 1 are."
	^ (GtsV2StateCrate new placement: { { 1. 0. 16. 32. { 2. 1024 } }. { 2. 0. 16. 32. #(1) } }; yourself) admit
]

{ #category : #cases }
GtsV2StateOperationTest >> caseOverflow [
	^ (GtsV2StateCrate new
		placement: { { 1. 0. 16. 32. { 2. 1024 } }. { 2. 16. 16. 18446744073709551615. #(1) } }; yourself) admit
]

{ #category : #cases }
GtsV2StateOperationTest >> caseEpoch [
	| builder layout disk outcome |
	builder := GtsV2StateCrate new.
	layout := builder admit.
	disk := self diskOf: layout.
	outcome := self
		publish: (self request: { self exposure: 46 at: 7 } of: layout definition: builder previous expecting: 0 id: 105)
		to: disk layout: layout.
	self assert: disk written equals: 0.
	^ outcome first
]

{ #category : #cases }
GtsV2StateOperationTest >> caseMissing [
	"The snapshot ends before the selected slot of coordinate one, and the layout itself judges it."
	| crate |
	crate := self crate.
	^ crate first recover: (crate second data copyFrom: 1 to: (crate first banks first at: 2) offset) meter: self meter
]

{ #category : #cases }
GtsV2StateOperationTest >> caseDuplicate [
	"The slot of coordinate one names coordinate zero, under recomputed P1 fields."
	| crate layout slot frame |
	crate := self crate.
	layout := crate first.
	slot := layout banks first second.
	frame := self pageFrameOf: { 2. layout release. layout definition record. 0. 0. slot size }
		payload: (slot area: crate second data from: slot payloadAt to: slot payloadAt + slot size)
		critical: false transparent: true.
	self assert: frame size equals: slot end - slot offset.
	crate second data replaceFrom: slot offset + 1 to: slot end with: frame startingAt: 1.
	^ self recover: crate second layout: crate first
]

{ #category : #cases }
GtsV2StateOperationTest >> caseWriters [
	| crate other |
	crate := self crate.
	other := self request: { self exposure: 47 at: 7 } of: crate first expecting: 0 id: 78.
	^ { self update: crate first. other } collect: [ :request | (self publish: request to: crate second layout: crate first) first ]
]

{ #category : #cases }
GtsV2StateOperationTest >> caseRetry [
	| crate written again |
	crate := self crate.
	self publish: (self update: crate first) to: crate second layout: crate first.
	written := crate second written.
	again := self publish: (self update: crate first) to: crate second layout: crate first.
	self assert: crate second written equals: written.
	self assert: again first equals: #committed.
	^ self record: { 'generation' -> again second }
]

{ #category : #cases }
GtsV2StateOperationTest >> caseReusedId [
	| crate |
	crate := self crate.
	self publish: (self update: crate first) to: crate second layout: crate first.
	^ (self publish: (self request: { self exposure: 47 at: 7 } of: crate first expecting: 0 id: 105) to: crate second layout: crate first) first
]

{ #category : #private }
GtsV2StateOperationTest >> interruptedBy: aBlock [
	"The state that recovery finds after the two-page update stops as the block arranges on the disk."
	| crate |
	crate := self crate.
	aBlock value: crate second.
	self should: [ self publish: (self twoPageUpdate: crate first) to: crate second layout: crate first ] raise: GtsV2StateIndeterminate.
	^ self exposuresOf: crate second layout: crate first
]

{ #category : #cases }
GtsV2StateOperationTest >> caseInterruptData [
	"One barrier covers both inactive pages. The update stops after it, at the first write of the decision."
	^ self interruptedBy: [ :disk | disk failWrite: 7 ]
]

{ #category : #cases }
GtsV2StateOperationTest >> caseInterruptDecision [
	"Both pages are durable. The payload of the decision is written and its digest is not."
	^ self interruptedBy: [ :disk | disk failWrite: 8 ]
]

{ #category : #cases }
GtsV2StateOperationTest >> caseDurable [
	"The decision is written in full and its barrier is not acknowledged."
	^ self interruptedBy: [ :disk | disk failBarrier: 3 ]
]

{ #category : #cases }
GtsV2StateOperationTest >> caseDamagedWinner [
	| crate at |
	crate := self crate.
	self publish: (self twoPageUpdate: crate first) to: crate second layout: crate first.
	at := crate first banks second first payloadAt + 1.
	crate second data at: at put: ((crate second data at: at) bitXor: 1).
	^ self recover: crate second layout: crate first
]

{ #category : #cases }
GtsV2StateOperationTest >> caseCertified [
	"The storage holds the whole file behind its write fence, as it does for a P11 certified prefix."
	| crate outcome |
	crate := self crate.
	crate second denyBelow: crate second data size.
	outcome := self publish: (self update: crate first) to: crate second layout: crate first.
	self assert: crate second written equals: 0.
	^ outcome first
]

{ #category : #cases }
GtsV2StateOperationTest >> casePageLimit [
	"The allowance covers both decisions and one of the two selected pages."
	| crate slots allowance |
	crate := self crate.
	slots := crate first banks first.
	allowance := 2 * slots last hashCost + slots first hashCost.
	self assert: slots size equals: 3.
	^ GtsV2StatePublication
		recover: crate second layout: crate first
		meter: (GtsV2StateMeter read: 65536 write: 0 hashed: allowance crypto: 1024) freeze: false
]

{ #category : #cases }
GtsV2StateOperationTest >> caseDecisionRead [
	"The storage gives one snapshot of the file, so the failed read of a decision is the failed read of the snapshot."
	| crate |
	crate := self crate.
	crate second beUnreadable.
	^ self recover: crate second layout: crate first
]

{ #category : #private }
GtsV2StateOperationTest >> read: bytes registry: version [
	"The file_result record of a whole read."
	^ ((GtsV2ContentRead on: bytes) readers: 1 registryVersion: version; result) last
]

{ #category : #private }
GtsV2StateOperationTest >> pagesOf: segment [
	^ (segment at: 17) select: [ :frame | frame fourth = #(2 23) ]
]

{ #category : #cases }
GtsV2StateOperationTest >> caseOldPageReader [
	| crate old new pages |
	crate := self crate.
	new := self read: crate second data registry: 3.
	old := self read: crate second data registry: 2.
	pages := self pagesOf: old second last.
	self assert: pages size equals: 6.
	self assert: (pages allSatisfy: [ :frame | (frame at: 11) size = 1 and: [
		(frame at: 11) first first = 5 and: [ (frame at: 11) first third = #(2 #(2 23)) ] ] ]).
	^ self record: {
		'page' -> ((pages collect: [ :frame | (frame at: 11) first second ]) asSet = (Set with: #(2 2))
			ifTrue: [ 'unknown_frame_type' ]).
		'transparent' -> ((old second last at: 14) = (pages collect: [ :frame | frame first ])).
		'committed_frames' -> (old second last at: 12).
		'fold' -> (self unchanged: ((old second last at: 16) = (new second last at: 16) and: [ old fourth = new fourth ])) }
]

{ #category : #cases }
GtsV2StateOperationTest >> caseWholePage [
	| crate read segment pages states |
	crate := self crate.
	read := (GtsV2ContentRead on: crate second data) readers: 1 registryVersion: 3; yourself.
	segment := read result last second last.
	pages := self pagesOf: segment.
	states := (pages collect: [ :frame | frame at: 9 ]) asSet.
	self assert: pages size equals: 6.
	self assert: (pages allSatisfy: [ :frame | (frame at: 11) isEmpty ]).
	^ self record: {
		'page' -> (states = (Set with: #(2)) ifTrue: [ 'not_content' ]).
		'committed_frames' -> (segment at: 12).
		'authenticated_pages' -> (pages inject: 0 into: [ :sum :frame | sum + (frame at: 8) size ]) }
]

{ #category : #private }
GtsV2StateOperationTest >> findingOfPage: content critical: critical transparent: transparent [
	"The finding on the first page of the crate with another content record or flag, under recomputed P1 fields."
	^ self findingOfPageFrame: [ :layout :slot :payload |
		self pageFrameOf: (content value: layout value: slot) payload: payload critical: critical transparent: transparent ]
]

{ #category : #private }
GtsV2StateOperationTest >> pageFrameOf: content payload: payload critical: critical transparent: transparent [
	^ self pageFrameOf: content payload: payload critical: critical transparent: transparent storage: #(1) stored: payload signatures: #()
]

{ #category : #private }
GtsV2StateOperationTest >> pageFrameOf: content payload: payload critical: critical transparent: transparent storage: storage stored: stored signatures: signatures [
	"A frame of type 23 with the digest and the identifier of its fields."
	| identity |
	identity := (GtsCborWriter encode: 23), (GtsCborWriter encode: critical), (GtsCborWriter encode: transparent),
		(GtsCborWriter encode: content), (GtsCborWriter encode: payload size),
		(GtsCborWriter encode: (GtsBlake3 deriveWith: 'gts2 payload' bytes: payload)).
	^ #[139 2], identity, (GtsCborWriter encode: storage), (GtsCborWriter encode: stored),
		(GtsCborWriter encode: (GtsBlake3 deriveWith: 'gts2 frame' prefix: #[135 88 32], GtsV2StateLayout opener
			bytes: identity from: 1 to: identity size + 1)),
		(GtsCborWriter encode: signatures)
]

{ #category : #private }
GtsV2StateOperationTest >> findingOfPageFrame: aBlock [
	"The finding on the frame that the block forms from { layout. slot. payload } in place of the first page of the crate."
	| crate layout slot frame bytes page findings |
	crate := self crate.
	layout := crate first.
	slot := layout banks first first.
	bytes := crate second data.
	frame := aBlock value: layout value: slot value: (slot area: bytes from: slot payloadAt to: slot payloadAt + slot size).
	page := (((self read: (bytes copyFrom: 1 to: slot offset), frame, (bytes copyFrom: slot end + 1 to: bytes size) registry: 3)
		second last) at: 17) first.
	self assert: (page at: 9) equals: #(3 2).
	findings := (page at: 11) select: [ :finding | finding first = 7 ].
	self assert: findings size equals: 1.
	^ self record: {
		'finding' -> 'malformed_value'.
		'reason' -> (#('not_deterministic' 'wrong_type' 'wrong_length' 'out_of_range' 'unregistered_value'
			'unordered_or_repeated' 'inconsistent_counts' 'forbidden_combination') at: findings first second second - 2) }
]

{ #category : #cases }
GtsV2StateOperationTest >> caseSlotLength [
	^ self findingOfPage: [ :layout :slot | { 2. layout release. layout definition record. 0. 0. slot size + 1 } ] critical: false transparent: true
]

{ #category : #cases }
GtsV2StateOperationTest >> casePageRevision [
	^ self findingOfPage: [ :layout :slot | { 3. layout release. layout definition record. 0. 0. slot size } ] critical: false transparent: true
]

{ #category : #cases }
GtsV2StateOperationTest >> casePageFlags [
	"The case clears the transparent flag. A critical page has the same finding. An ordinary page also leaves the commit of the segment short, which is not judged here."
	| content observed |
	content := [ :layout :slot | { 2. layout release. layout definition record. 0. 0. slot size } ].
	observed := self findingOfPage: content critical: false transparent: false.
	self assert: (self findingOfPage: content critical: true transparent: true) equals: observed.
	^ observed
]

{ #category : #cases }
GtsV2StateOperationTest >> caseOlderInspector [
	"The descriptors of the Wasm and Lua releases under the older registry. Under registry 3 the same release has a state."
	| observed |
	observed := #('wasm' 'lua') collect: [ :label | | source old new descriptors |
		source := (STONJSON fromString: '/workspace/vectors/v2/P12/executables.json' asFileReference contents) at: 'cases'.
		source := source detect: [ :each | (each at: 'label') = label ].
		old := self reader: source registry: 2.
		new := self reader: source registry: 3.
		descriptors := (old result last second last at: 17) select: [ :frame | frame fourth = #(2 24) ].
		self assert: descriptors size equals: 1.
		self assert: ((new result last second last at: 17) allSatisfy: [ :frame | (frame at: 11) isEmpty ]).
		self assert: (self releaseOf: source in: new) notNil.
		self record: {
			'descriptor' -> (((descriptors first at: 11) collect: [ :finding | { finding first. finding second. finding third } ]) = { { 5. #(2 2). #(2 #(2 24)) } }
				ifTrue: [ 'unknown_frame_type' ]).
			'fold' -> ((((old result last second last at: 17) allSatisfy: [ :frame | frame fourth = #(2 24) or: [ (frame at: 11) isEmpty ] ])
				and: [ (old result last second last at: 12) = (new result last second last at: 12) ]) ifTrue: [ 'continues' ] ifFalse: [ 'stops' ]).
			'release_state' -> ((self releaseOf: source in: old) ifNil: [ 'unavailable' ] ifNotNil: [ 'available' ]) } ].
	self assert: observed first equals: observed second.
	^ observed first
]

{ #category : #private }
GtsV2StateOperationTest >> reader: source registry: version [
	"The reader of the release of a case of the executable description, after its read."
	| bytes read |
	bytes := ('/workspace/vectors/v2/P12/', (source at: 'input_file')) asFileReference binaryReadStreamDo: [ :stream | stream upToEnd ].
	read := (GtsV2ContentRead on: bytes) readers: 1 registryVersion: version; yourself.
	read result.
	^ read
]

{ #category : #private }
GtsV2StateOperationTest >> releaseOf: source in: read [
	^ read wireReport stateCommitOf: (GtsHex decode: (source at: 'release'))
]

{ #category : #private }
GtsV2StateOperationTest >> saltOf: slot in: disk [
	^ slot area: disk data from: slot payloadAt to: slot payloadAt + 32
]

{ #category : #private }
GtsV2StateOperationTest >> saltsIn: disk layout: layout [
	^ (layout banks first, layout banks second) collect: [ :slot | self saltOf: slot in: disk ]
]

{ #category : #private }
GtsV2StateOperationTest >> freshness: condition [
	^ condition ifTrue: [ 'fresh' ] ifFalse: [ 'reused' ]
]

{ #category : #cases }
GtsV2StateOperationTest >> casePrivate [
	| crate layout disk before old new state slots |
	crate := self privateCrate.
	layout := crate first.
	disk := crate second.
	before := disk data size.
	old := self saltsIn: disk layout: layout.
	self publish: (self update: layout) to: disk layout: layout.
	new := (self saltsIn: disk layout: layout) reject: [ :salt | old includes: salt ].
	state := self recover: disk layout: layout.
	slots := layout banks second.
	^ self record: {
		'data_slot_lengths' -> (slots allButLast collect: [ :slot | slot size ]).
		'decision_slot_length' -> slots last size.
		'generation' -> state generation.
		'exposure_7' -> ((layout fields at: 2) decode: state image at: 7).
		'file_length' -> (self unchanged: disk data size = before).
		'salt' -> (self freshness: (new size = 2 and: [ new asSet size = 2 ])) }
]

{ #category : #cases }
GtsV2StateOperationTest >> casePrivateRetry [
	"The first update stops at the barrier of its page. A new invocation then writes the same slot."
	| crate layout disk slot first second old |
	crate := self privateCrate.
	layout := crate first.
	disk := crate second.
	slot := layout banks second first.
	old := self saltsIn: disk layout: layout.
	disk failBarrier: 2.
	self should: [ self publish: (self update: layout) to: disk layout: layout ] raise: GtsV2StateIndeterminate.
	first := self saltOf: slot in: disk.
	self
		assert: (self publish: (self request: { self exposure: 46 at: 7 } of: layout expecting: 0 id: 78) to: disk layout: layout) first
		equals: #committed.
	second := self saltOf: slot in: disk.
	^ self record: {
		'generation' -> (self recover: disk layout: layout) generation.
		'salt' -> (self freshness: (first ~= second and: [ (old includes: first) not and: [ (old includes: second) not ] ])).
		'nonce_derivation' -> ((self nonceOf: slot salt: first) ~= (self nonceOf: slot salt: second) ifTrue: [ 'new' ] ifFalse: [ 'repeated' ]) }
]

{ #category : #private }
GtsV2StateOperationTest >> nonceOf: slot salt: salt [
	^ (slot keysOf: self protection secret salt: salt meter: self meter) copyFrom: 33 to: 44
]

{ #category : #private }
GtsV2StateOperationTest >> faultedPageOf: aBlock [
	"Recover the updated private crate after its selected page is replaced by the stored bytes that the block forms from { slot. stored }, under a recomputed digest and identifier and a decision that names them."
	| crate layout disk slot stored identity state parts decision plain opened |
	crate := self privateCrate.
	layout := crate first.
	disk := crate second.
	self publish: (self update: layout) to: disk layout: layout.
	state := self recover: disk layout: layout.
	slot := layout banks second first.
	stored := aBlock value: slot value: (slot area: disk data from: slot payloadAt to: slot payloadAt + slot size).
	identity := slot identityOf: stored meter: self meter.
	parts := { identity first. stored. identity last }.
	disk data replaceFrom: slot offset + 1 to: slot end with: (slot envelope: parts) startingAt: 1.
	self assert: (slot open: disk data key: layout key meter: self meter) isNil.
	decision := layout banks second last.
	opened := decision open: disk data key: layout key meter: self meter.
	self assert: opened notNil.
	plain := GtsV2StatePublication
		decision: 1 image: state image invocation: state invocation request: state request
		ids: { identity last. state identifiers second } selection: state selection meter: self meter layout: layout.
	parts := decision prepare: plain key: layout key meter: self meter salt: self nextSalt.
	disk data replaceFrom: decision offset + 1 to: decision end with: (decision envelope: parts) startingAt: 1.
	self assert: (disk data size) equals: layout size.
	^ [ self recover: disk layout: layout ] on: GtsV2StateInvalid do: [ :refusal |
		self assert: refusal messageText equals: 'selected page integrity'.
		refusal pass ]
]

{ #category : #cases }
GtsV2StateOperationTest >> casePrivatePadding [
	"The page is authenticated with a one in its last padding byte."
	^ self faultedPageOf: [ :slot :stored | | salt material aad clear sealed |
		salt := stored copyFrom: 1 to: 32.
		aad := slot instVarNamed: 'aad'.
		material := slot keysOf: self protection secret salt: salt meter: self meter.
		clear := GtsV2AesGcmSiv
			decrypt: (stored copyFrom: 33 to: stored size - 32)
			key: (material copyFrom: 1 to: 32) nonce: (material copyFrom: 33 to: 44) additionalData: aad.
		clear at: clear size put: 1.
		sealed := GtsV2AesGcmSiv
			encrypt: clear key: (material copyFrom: 1 to: 32) nonce: (material copyFrom: 33 to: 44) additionalData: aad.
		salt, sealed, (GtsV2SealedHash hmacSha256Key: (material copyFrom: 45 to: 76) message: aad, salt, sealed) ]
]

{ #category : #cases }
GtsV2StateOperationTest >> casePrivateTag [
	"One bit of the tag differs, under the commitment of the damaged bytes."
	^ self faultedPageOf: [ :slot :stored | | sealed aad material |
		sealed := stored copyFrom: 1 to: stored size - 32.
		sealed at: sealed size put: (sealed last bitXor: 1).
		aad := slot instVarNamed: 'aad'.
		material := slot keysOf: self protection secret salt: (stored copyFrom: 1 to: 32) meter: self meter.
		sealed, (GtsV2SealedHash hmacSha256Key: (material copyFrom: 45 to: 76) message: aad, sealed) ]
]

{ #category : #cases }
GtsV2StateOperationTest >> caseNoKey [
	ledger := GtsV2StateCountingLedger new.
	^ (GtsV2StateCrate new key: self protection) admitWith: nil
]

{ #category : #cases }
GtsV2StateOperationTest >> caseSecretBudget [
	"The default update commits, and the allowance then has no encryption left."
	| crate written |
	crate := self privateCrate.
	self assert: (self publish: (self update: crate first) to: crate second layout: crate first) equals: { #committed. 1 }.
	written := crate second written.
	ledger allowEncryptions: 0.
	^ [ self publish: (self request: { self exposure: 47 at: 7 } of: crate first expecting: 1 id: 78) to: crate second layout: crate first ]
		ifCurtailed: [ self assert: crate second written equals: written ]
]

{ #category : #cases }
GtsV2StateOperationTest >> casePrivatePresentZero [
	| crate layout disk before state |
	crate := self privateCrate.
	layout := crate first.
	disk := crate second.
	before := disk data size.
	self publish: (self update: layout) to: disk layout: layout.
	self publish: (self request: { { 1. 7. { 2. #[0 0] } } } of: layout expecting: 1 id: 78) to: disk layout: layout.
	state := self recover: disk layout: layout.
	^ self record: {
		'generation' -> state generation.
		'byte_128' -> (state image at: 129).
		'data_slot_lengths' -> (layout banks first allButLast collect: [ :slot | slot size ]).
		'file_length' -> (self unchanged: disk data size = before) }
]

{ #category : #private }
GtsV2StateOperationTest >> imageCases [
	^ #('initial' 'update' 'present-zero' 'packed' 'unknown-field' 'alias' 'overflow' 'enum' 'epoch')
]

{ #category : #private }
GtsV2StateOperationTest >> publicationCases [
	^ #('missing' 'duplicate' 'writers' 'retry' 'reused-id' 'interrupt-data' 'interrupt-decision' 'durable'
		'damaged-winner' 'certified' 'page-limit' 'decision-read')
]

{ #category : #private }
GtsV2StateOperationTest >> readerCases [
	^ #('old-page-reader' 'whole-page' 'slot-length' 'page-revision' 'page-flags' 'older-inspector')
]

{ #category : #private }
GtsV2StateOperationTest >> privateCases [
	^ #('private' 'private-retry' 'private-padding' 'private-tag' 'no-key' 'secret-budget' 'private-present-zero')
]

{ #category : #private }
GtsV2StateOperationTest >> casesWithoutAnInterface [
	"The engine has no forward or range read, does not inspect or admit an operation descriptor, runs no guest and judges no signed observation."
	^ #('forward-page' 'range-page' 'forward-descriptor'
		'inspect' 'absent-code' 'wrong-contract'
		'guest-retry' 'flush-failure' 'wasm' 'lua' 'unsigned-width'
		'unavailable-runtime' 'wasm-start' 'lua-binary' 'unknown-import' 'slot' 'neighbour' 'trap' 'fuel'
		'memory' 'invalid-output'
		'historical' 'unsigned-image' 'substitution' 'no-role' 'conflict' 'claimed-time' 'trusted-time' 'partial-view' 'external')
]

{ #category : #tests }
GtsV2StateOperationTest >> testImageAndRequestCases [
	self assertCases: self imageCases
]

{ #category : #tests }
GtsV2StateOperationTest >> testPublicationAndRecoveryCases [
	self assertCases: self publicationCases
]

{ #category : #tests }
GtsV2StateOperationTest >> testReaderCases [
	self assertCases: self readerCases
]

{ #category : #tests }
GtsV2StateOperationTest >> testPageEnvelopeIsPlainAndUnsigned [
	"P1 3.2 gives a page plain storage and no signature."
	| content expected |
	content := [ :layout :slot | { 2. layout release. layout definition record. 0. 0. slot size } ].
	expected := self record: { 'finding' -> 'malformed_value'. 'reason' -> 'forbidden_combination' }.
	self assert: (self findingOfPageFrame: [ :layout :slot :payload | | stored |
		stored := GtsV2CanonicalStorage compressed: payload.
		self pageFrameOf: (content value: layout value: slot) payload: payload critical: false transparent: true
			storage: { 2. 1. GtsV2CanonicalStorage storedCheck: stored } stored: stored signatures: #() ])
		equals: expected.
	self assert: (self findingOfPageFrame: [ :layout :slot :payload |
		self pageFrameOf: (content value: layout value: slot) payload: payload critical: false transparent: true
			storage: #(1) stored: payload signatures: { { 2. layout release. ByteArray new: 3373 } } ])
		equals: expected
]

{ #category : #private }
GtsV2StateOperationTest >> envelopeOfType: type registry: registry storage: storage [
	"The envelope of a noncritical frame of a type from 19 to 26 with zero digests, one stored byte and a content record of its shape, for a reader of registry 3."
	| frame digest name content |
	digest := ByteArray new: 32.
	name := { 1. digest }.
	content := {
		#().
		#().
		{ 0. digest }.
		#(0 1).
		{ 1. digest. { name. 1 }. 0. 0. 9 }.
		#(1).
		{ 0. #(1). name. 1. 1. 1 }.
		#(1 1 1 0 1) } at: type - 18.
	frame := #[139 2], (GtsCborWriter encode: type), (GtsCborWriter encode: false), (GtsCborWriter encode: type = 23), (GtsCborWriter encode: content), #[1 88 32], digest,
		(GtsCborWriter encode: storage), #[65 0 88 32], (ByteArray new: 32), #[128].
	^ GtsV2FrameEnvelope read: (GtsV2Field walker: (GtsV2CborWalker on: frame) from: 1 to: frame size + 1) registry: registry reader: 3
]

{ #category : #tests }
GtsV2StateOperationTest >> testRegistry3TypesAreKnownInALaterSegment [
	"A reader of registry 3 gives no unknown-type finding on types 19 to 26 in a segment of version 4, and refuses them in one of version 2."
	(19 to: 26) do: [ :type |
		self deny: (self envelopeOfType: type registry: 4 storage: #(1)) hasUnknownType.
		self assert: (self envelopeOfType: type registry: 2 storage: #(1)) problem equals: 'forbidden_combination' ]
]

{ #category : #tests }
GtsV2StateOperationTest >> testDescriptorAndSourceIndexAreStoredPlain [
	"P1 3.2: compressed storage is a forbidden combination, and P1 5.4 damages the payload of the index alone."
	| compressed descriptor index |
	compressed := { 2. 1. ByteArray new: 16 }.
	self assert: (self envelopeOfType: 24 registry: 3 storage: #(1)) problem isNil.
	descriptor := self envelopeOfType: 24 registry: 3 storage: compressed.
	index := self envelopeOfType: 26 registry: 3 storage: compressed.
	self assert: descriptor problem equals: 'forbidden_combination'.
	self assert: index problem equals: 'forbidden_combination'.
	self assert: (index instVarNamed: 'referenceFault').
	"A later segment can name a form that the reader does not hold (P2-60), with the finding of the same frame stored plain. The compressed form is one that the reader holds, whatever its codec."
	#(23 24 25 26) do: [ :type |
		self
			assert: (self envelopeOfType: type registry: 4 storage: #(4)) problem
			equals: (self envelopeOfType: type registry: 4 storage: #(1)) problem.
		self
			assert: (self envelopeOfType: type registry: 4 storage: { 2. 9. ByteArray new: 16 }) problem
			equals: 'forbidden_combination' ].
	self deny: (descriptor instVarNamed: 'referenceFault') = true
]

{ #category : #tests }
GtsV2StateOperationTest >> testPrivateCases [
	self assertCases: self privateCases
]

{ #category : #tests }
GtsV2StateOperationTest >> testEveryCaseIsJudgedOrNamedAsUnsupported [
	"A case that a later description adds is not passed over in silence."
	| named |
	named := self imageCases, self publicationCases, self readerCases, self privateCases, self casesWithoutAnInterface.
	self assert: named asSet size equals: named size.
	self assert: (self cases collect: [ :each | each first ]) asSet equals: named asSet
]
