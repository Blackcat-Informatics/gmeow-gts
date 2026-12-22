"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateLayout,
	#superclass : #Object,
	#instVars : [ 'prefix', 'release', 'definition', 'instance', 'schema', 'placement', 'revision', 'pages', 'initialDigest', 'initial', 'fields', 'objects', 'banks', 'terminal', 'terminalIdentifier', 'key', 'epoch' ],
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2StateLayout class >> header [
	"The fixed registry 3 header of a working file: [1, 2, 3, 1, [1], [1], [1]]."
	^ GtsCborWriter encode: #(1 2 3 1 #(1) #(1) #(1))
]

{ #category : #constants }
GtsV2StateLayout class >> opener [
	"The identifier of the fixed header."
	^ GtsBlake3 deriveWith: 'gts2 header' bytes: self header
]

{ #category : #admission }
GtsV2StateLayout class >> admitPrefix: prefix release: release definition: definition assets: assets maxElements: maxElements key: key revision: revision predecessor: predecessor debit: debit [
	"Admit an independently pinned, single-segment release whose prefix the caller has already read and checked as one release ending at the commit release, with only index frames after it. definition is a GtsV2StatePin and assets a Dictionary from GtsV2StatePin to every complete P4 body that the caller resolved under its own authority. key is a GtsV2StateProtection or nil, revision is 1 or 2 and debit a block of a resource name and a count. predecessor is nil for epoch zero and otherwise an Array of the independently admitted pins of the immediately preceding definition and frozen manifest. Signals GtsV2StateContinuation when the definition does not continue that predecessor, GtsV2StateMigration when its migration record does not bind the predecessor, GtsV2StateUnsupported when a migrated definition has no admitted predecessor, GtsV2StateOpaque when the definition is private and key does not name its key, GtsV2StateCapacity when a limit refuses and GtsV2StateInvalid for any other contradiction."
	| get d epoch initialPin initial objects schemaPin placementPin table pages decisionSize end banks range terminal slot |
	GtsV2StateRecord require: (revision = 1 or: [ revision = 2 ]).
	get := [ :pin | assets at: pin ifAbsent: [ GtsV2StateInvalid reason: 'unbound state asset' ] ].
	d := GtsV2StateRecord fields: (GtsV2StateRecord decodeDefinition: (get value: definition)) size: 10.
	GtsV2StateRecord require: ((d at: 1) = 'gts2 state' and: [ (GtsV2StateRecord number: (d at: 2)) = 1 ]).
	epoch := GtsV2StateRecord number: (d at: 4).
	(epoch = 0 and: [ predecessor isNil ])
		ifTrue: [ GtsV2StateRecord require: (GtsCborWriter encode: (d at: 10)) = #[129 1] ]
		ifFalse: [
			self checkLineage: d predecessor: predecessor get: get.
			self checkMigration: d predecessor: predecessor get: get ].
	self checkProtection: (d at: 9) key: key.
	initialPin := GtsV2StatePin parse: (d at: 7).
	initial := get value: initialPin.
	objects := (assets keys collect: [ :pin | pin digest ]) asSet.
	schemaPin := GtsV2StatePin parse: (d at: 5).
	placementPin := GtsV2StatePin parse: (d at: 6).
	table := GtsV2StateImage
		validate: initial pages: (d at: 8)
		schema: (get value: schemaPin) layout: (get value: placementPin)
		asset: get objects: objects maxElements: maxElements debit: debit.
	pages := (d at: 8) asArray.
	end := prefix size + self header size.
	decisionSize := 136 + (revision = 2 ifTrue: [ (pages size + 7) // 8 ] ifFalse: [ 0 ]).
	banks := (0 to: 1) collect: [ :bank |
		((pages collect: [ :pageSize | pageSize + 8 ]) copyWith: decisionSize) withIndexCollect: [ :length :index |
			slot := GtsV2StateSlot
				offset: end opener: self opener release: release definition: definition
				revision: revision bank: bank index: index - 1 plainSize: length protection: key.
			end := slot end.
			slot ] ].
	range := GtsV2Range new.
	range add: self opener.
	terminal := self plainFrame: self opener type: 14 content: { 0. range root } payload: #[].
	^ self new
		setPrefix: prefix release: release definition: definition instance: (GtsV2StateRecord octets: (d at: 3))
		schema: schemaPin placement: placementPin revision: revision pages: pages;
		setInitialPin: initialPin initial: initial fields: table objects: objects
		banks: banks terminal: terminal first terminalIdentifier: terminal last key: key epoch: epoch;
		yourself
]

{ #category : #admission }
GtsV2StateLayout class >> checkProtection: protection key: key [
	"Require the protection of the definition to agree with the page key."
	| mode option tag keyId |
	protection = #('clear' #(1)) ifTrue: [
		GtsV2StateRecord require: key isNil.
		^ self ].
	mode := (GtsV2StateRecord fields: protection size: 2) first.
	option := (GtsV2StateRecord fields: protection size: 2) second.
	tag := (GtsV2StateRecord fields: option size: 2) first.
	keyId := (GtsV2StateRecord fields: option size: 2) second.
	GtsV2StateRecord require: (mode = 'private' and: [ (GtsV2StateRecord number: tag) = 2 ]).
	GtsV2StateRecord octets: keyId.
	(key isNil or: [ key keyId ~= keyId ])
		ifTrue: [ ^ GtsV2StateOpaque new signal: 'the definition is private and the key does not name its key' ]
]

{ #category : #admission }
GtsV2StateLayout class >> checkLineage: d predecessor: predecessor get: get [
	"Require the same instance and exactly the next epoch (P12-3). Check the immediate predecessor only, without recursing through migrations. Signals GtsV2StateContinuation when the definition cannot continue it, including epoch zero, and GtsV2StateUnsupported when no predecessor is admitted."
	| epoch related |
	predecessor ifNil: [ ^ GtsV2StateUnsupported new signal: 'migrated state needs an admitted predecessor' ].
	epoch := GtsV2StateRecord number: (d at: 4).
	epoch = 0 ifTrue: [ ^ GtsV2StateContinuation reason: 'epoch zero has no predecessor' ].
	related := [ | previous |
		previous := GtsV2StateRecord fields: (GtsV2StateRecord decodeDefinition: (get value: predecessor first)) size: 10.
		GtsV2StateRecord require: ((previous at: 1) = 'gts2 state' and: [ (GtsV2StateRecord number: (previous at: 2)) = 1 ]).
		{ (GtsV2StateRecord octets: (previous at: 3)) = (GtsV2StateRecord octets: (d at: 3)).
			GtsV2StateRecord number: (previous at: 4) } ]
		on: GtsV2StateInvalid
		do: [ :refusal | ^ GtsV2StateContinuation reason: 'predecessor definition' ].
	(related first and: [ related last + 1 = epoch ])
		ifFalse: [ ^ GtsV2StateContinuation reason: 'instance or epoch' ]
]

{ #category : #admission }
GtsV2StateLayout class >> checkMigration: d predecessor: predecessor get: get [
	"Require the migration to bind the predecessor pins and the initial image. Signals GtsV2StateMigration when the migration record is absent, malformed or binds other pins and GtsV2StateUnsupported when no predecessor is admitted."
	| migration expected |
	predecessor ifNil: [ ^ GtsV2StateUnsupported new signal: 'migrated state needs an admitted predecessor' ].
	migration := [ | option |
		option := GtsV2StateRecord fields: (d at: 10) size: 2.
		GtsV2StateRecord require: (GtsV2StateRecord number: option first) = 2.
		GtsV2StateRecord fields: (GtsV2StateRecord decode: (get value: (GtsV2StatePin parse: option last))) size: 3 ]
		on: GtsV2StateInvalid
		do: [ :refusal | ^ GtsV2StateMigration reason: 'migration record' ].
	expected := { predecessor first record. predecessor last record. d at: 7 }.
	(GtsCborWriter encode: migration) = (GtsCborWriter encode: expected)
		ifFalse: [ ^ GtsV2StateMigration reason: 'migration pins' ]
]

{ #category : #framing }
GtsV2StateLayout class >> plainFrame: predecessor type: type content: content payload: payload [
	"Answer { frame. identifier } of an unsigned, uncompressed frame of a type that is neither parity nor a state page."
	| identity identifier |
	identity := ByteArray streamContents: [ :stream |
		GtsCborWriter write: type on: stream.
		GtsCborWriter write: type < 14 on: stream.
		GtsCborWriter write: false on: stream.
		GtsCborWriter write: content on: stream.
		GtsCborWriter write: payload size on: stream.
		GtsCborWriter write: (GtsBlake3 deriveWith: 'gts2 payload' bytes: payload) on: stream ].
	identifier := GtsBlake3 deriveWith: 'gts2 frame' prefix: #[135 88 32], predecessor bytes: identity from: 1 to: identity size + 1.
	^ { #[139 2], identity, #[129 1], (GtsCborWriter encode: payload), (GtsCborWriter encode: identifier), #[128]. identifier }
]

{ #category : #decoding }
GtsV2StateLayout class >> little: octets [
	"The unsigned integer of the little-endian octets."
	^ octets reverse inject: 0 into: [ :total :byte | (total bitShift: 8) + byte ]
]

{ #category : #initialization }
GtsV2StateLayout >> setPrefix: aPrefix release: aRelease definition: aDefinition instance: anInstance schema: aSchema placement: aPlacement revision: aRevision pages: somePages [
	prefix := aPrefix.
	release := aRelease.
	definition := aDefinition.
	instance := anInstance.
	schema := aSchema.
	placement := aPlacement.
	revision := aRevision.
	pages := somePages
]

{ #category : #initialization }
GtsV2StateLayout >> setInitialPin: pin initial: image fields: table objects: names banks: slots terminal: bytes terminalIdentifier: identifier key: aKey epoch: anEpoch [
	initialDigest := pin digest.
	initial := image.
	fields := table.
	objects := names.
	banks := slots.
	terminal := bytes.
	terminalIdentifier := identifier.
	key := aKey.
	epoch := anEpoch
]

{ #category : #accessing }
GtsV2StateLayout >> prefix [
	"The immutable prefix of the file."
	^ prefix
]

{ #category : #accessing }
GtsV2StateLayout >> release [
	"The identifier of the release commit."
	^ release
]

{ #category : #accessing }
GtsV2StateLayout >> definition [
	^ definition
]

{ #category : #accessing }
GtsV2StateLayout >> instance [
	^ instance
]

{ #category : #accessing }
GtsV2StateLayout >> schema [
	^ schema
]

{ #category : #accessing }
GtsV2StateLayout >> placement [
	^ placement
]

{ #category : #accessing }
GtsV2StateLayout >> revision [
	^ revision
]

{ #category : #accessing }
GtsV2StateLayout >> pages [
	"The size of each page in bytes."
	^ pages
]

{ #category : #accessing }
GtsV2StateLayout >> initialDigest [
	^ initialDigest
]

{ #category : #accessing }
GtsV2StateLayout >> initial [
	"The initial image."
	^ initial
]

{ #category : #accessing }
GtsV2StateLayout >> fields [
	"A Dictionary from field key to GtsV2StateField."
	^ fields
]

{ #category : #accessing }
GtsV2StateLayout >> banks [
	"Two Arrays of slots: one slot for each page, then the decision slot."
	^ banks
]

{ #category : #accessing }
GtsV2StateLayout >> terminal [
	"The closing commit frame."
	^ terminal
]

{ #category : #accessing }
GtsV2StateLayout >> terminalIdentifier [
	^ terminalIdentifier
]

{ #category : #accessing }
GtsV2StateLayout >> key [
	^ key
]

{ #category : #accessing }
GtsV2StateLayout >> epoch [
	^ epoch
]

{ #category : #accessing }
GtsV2StateLayout >> size [
	"The extent of the working file."
	^ banks last last end + terminal size
]

{ #category : #accessing }
GtsV2StateLayout >> reserved [
	^ banks inject: 0 into: [ :total :bank | bank inject: total into: [ :sum :slot | sum + slot size + 64 ] ]
]

{ #category : #images }
GtsV2StateLayout >> parts: image [
	"The pages of image."
	| start |
	start := 0.
	^ pages collect: [ :pageSize |
		start := start + pageSize.
		image copyFrom: start - pageSize + 1 to: start ]
]

{ #category : #images }
GtsV2StateLayout >> checkValues: image [
	"The layout never changes: every byte outside a field or presence mask is zero, every field value is valid and every object it names exists, even on recovery. Signals GtsV2StateInvalid otherwise."
	| occupied |
	GtsV2StateRecord require: image size = initial size.
	occupied := ByteArray new: image size.
	fields do: [ :column |
		0 to: column count - 1 do: [ :index | | value first |
			value := column decode: image at: index.
			(column kind = #object and: [ value notNil ])
				ifTrue: [ GtsV2StateRecord require: (objects includes: value) ].
			first := column address: index.
			GtsV2StateImage occupy: occupied from: first to: first + column width.
			column presence ifNotNil: [ :bit |
				GtsV2StateImage occupy: occupied from: bit + index to: bit + index + 1 ] ] ].
	1 to: image size do: [ :index |
		GtsV2StateRecord require: ((image at: index) bitAnd: ((occupied at: index) bitXor: 255)) = 0 ]
]

{ #category : #recovery }
GtsV2StateLayout >> verifyStructure: raw [
	"Signals GtsV2StateIncomplete for a file shorter than the extent and GtsV2StateInvalid when a fixed byte differs."
	| header |
	raw size < self size ifTrue: [ ^ GtsV2StateIncomplete reason: 'incomplete working extent' ].
	header := self class header.
	GtsV2StateRecord require: (raw size = self size and: [ raw beginsWith: prefix, header ]).
	banks do: [ :bank | bank do: [ :slot | slot checkShape: raw ] ].
	GtsV2StateRecord require: (raw endsWith: terminal)
]

{ #category : #recovery }
GtsV2StateLayout >> digestOf: raw meter: meter [
	meter debit: { #hashed -> raw size. #crypto -> 1 }.
	^ GtsBlake3 deriveWith: 'gts2 unit' bytes: raw
]

{ #category : #recovery }
GtsV2StateLayout >> recover: raw meter: meter [
	"Check both decisions first, then verify only the selected pages of the file image raw, a complete snapshot. Answers a GtsV2StateRecovered. Signals GtsV2StateIncomplete, GtsV2StateInvalid or GtsV2StateCapacity."
	| choices zero count decision generation bank body selection ids written chunks image all ordered |
	self verifyStructure: raw.
	count := pages size.
	zero := ByteArray new: 32.
	choices := OrderedCollection new.
	#(0 1) do: [ :bankNumber | | opened |
		opened := (banks at: bankNumber + 1) last open: raw key: key meter: meter.
		opened ifNotNil: [
			body := opened first.
			generation := self class little: (body copyFrom: 1 to: 8).
			selection := revision = 2
				ifTrue: [ self class little: (body copyFrom: 137 to: body size) ]
				ifFalse: [ ((1 bitShift: count) - 1) * bankNumber ].
			GtsV2StateRecord require: selection < (1 bitShift: count).
			generation = 0
				ifTrue: [
					GtsV2StateRecord require: (body copyFrom: 41 to: 104) = (zero, zero).
					GtsV2StateRecord require: (body copyFrom: 9 to: 40) = initialDigest.
					GtsV2StateRecord require: (revision = 1 or: [ selection = 0 ]) ]
				ifFalse: [ GtsV2StateRecord require: (body copyFrom: 41 to: 72) ~= zero ].
			choices add: { generation. bankNumber. body. selection } ] ].
	choices ifEmpty: [ ^ GtsV2StateInvalid reason: 'no intact decision' ].
	ordered := (choices asSortedCollection: [ :left :right |
		left first < right first or: [ left first = right first and: [ left second <= right second ] ] ]) asOrderedCollection.
	all := ordered asArray.
	ordered size = 2 ifTrue: [
		| older newer |
		older := ordered first.
		newer := ordered last.
		older first = newer first
			ifTrue: [
				GtsV2StateRecord require: older first = 0.
				GtsV2StateRecord require: (older third copyFrom: 1 to: 104) = (newer third copyFrom: 1 to: 104).
				GtsV2StateRecord require: (revision = 1 or: [ older third = newer third ]).
				ordered removeLast ]
			ifFalse: [ GtsV2StateRecord require: older first + 1 = newer first ] ].
	decision := ordered last.
	generation := decision first.
	bank := decision second.
	body := decision third.
	selection := decision fourth.
	chunks := OrderedCollection new.
	ids := OrderedCollection new.
	written := OrderedCollection new.
	0 to: count - 1 do: [ :index | | opened page |
		opened := ((banks at: ((selection bitShift: index negated) bitAnd: 1) + 1) at: index + 1) open: raw key: key meter: meter.
		opened ifNil: [ ^ GtsV2StateInvalid reason: 'selected page integrity' ].
		page := self class little: (opened first copyFrom: 1 to: 8).
		GtsV2StateRecord require: (page <= generation and: [ revision = 2 or: [ page = generation ] ]).
		written add: page.
		ids add: opened last.
		chunks add: (opened first copyFrom: 9 to: opened first size) ].
	image := chunks inject: #[] into: [ :joined :chunk | joined, chunk ].
	GtsV2StateRecord require: (body copyFrom: 105 to: 136) = (self digestOf: (body copyFrom: 137 to: body size), (ids inject: #[] into: [ :joined :id | joined, id ]) meter: meter).
	GtsV2StateRecord require: (body copyFrom: 9 to: 40) = (self digestOf: image meter: meter).
	generation = 0 ifTrue: [ GtsV2StateRecord require: image = initial ].
	self checkValues: image.
	^ GtsV2StateRecovered
		generation: generation bank: bank
		invocation: (body copyFrom: 41 to: 72) request: (body copyFrom: 73 to: 104)
		selection: selection identifiers: ids asArray pageGenerations: written asArray
		image: image
		decisions: (all collect: [ :choice | { choice first. choice third copyFrom: 41 to: 72. choice third copyFrom: 73 to: 104 } ])
]
