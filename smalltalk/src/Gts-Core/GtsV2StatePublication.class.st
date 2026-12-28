"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StatePublication,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2StatePublication class >> maximumGeneration [
	^ 18446744073709551615
]

{ #category : #recovery }
GtsV2StatePublication class >> snapshot: file layout: layout meter: meter [
	"The whole working file of the locked file, after the meter has charged its read. Signals GtsV2StateCapacity, GtsV2StateIncomplete, GtsV2StateOpaque or GtsV2StateIo."
	| data |
	meter debit: { #read -> layout size }.
	data := file snapshot: layout size.
	GtsV2StateRecord require: ((data isKindOf: ByteArray) and: [ data size = layout size ]).
	^ data
]

{ #category : #recovery }
GtsV2StatePublication class >> recover: storage layout: layout meter: meter freeze: freeze [
	"Select the decision under a shared lock; for freeze, first verify a durable snapshot. Answers a GtsV2StateRecovered. Signals GtsV2StateIndeterminate when the freeze barrier fails and the errors of GtsV2StateLayout>>recover:meter: otherwise."
	^ storage locked: false do: [ :file |
		freeze ifTrue: [
			[ file flush ] on: GtsV2StateIo do: [ :failure |
				^ GtsV2StateIndeterminate reason: 'freeze barrier' ] ].
		layout recover: (self snapshot: file layout: layout meter: meter) meter: meter ]
]

{ #category : #freezing }
GtsV2StatePublication class >> frozenManifest: release definition: definition instance: instance epoch: epoch schema: schema placement: placement generation: generation image: image [
	"The P12-14 manifest of an observation without graph or projection, encoded; definition, schema, placement and image are GtsV2StatePin."
	^ GtsCborWriter encode: {
		'gts2 frozen state'. 1. release. definition record. instance. epoch.
		schema record. placement record. generation. image record. #(1). #(1) }
]

{ #category : #freezing }
GtsV2StatePublication class >> freezeBlobs: storage layout: layout meter: meter [
	"The immutable P4 payloads of a direct observation in publication order, as { image. manifest }. The caller checks disclosure authority and persists both blobs together. The operation makes no currency, graph or projection claim. Signals the errors of recover:layout:meter:freeze: with freeze set."
	| state image |
	state := self recover: storage layout: layout meter: meter freeze: true.
	image := GtsV2StatePin digest: (layout digestOf: state image meter: meter) length: state image size.
	^ { state image.
		self frozenManifest: layout release definition: layout definition instance: layout instance
			epoch: layout epoch schema: layout schema placement: layout placement
			generation: state generation image: image }
]

{ #category : #building }
GtsV2StatePublication class >> little: value size: size [
	"The size little-endian octets of value."
	^ ((0 to: size - 1) collect: [ :index | (value bitShift: index * -8) bitAnd: 255 ]) asByteArray
]

{ #category : #building }
GtsV2StatePublication class >> decision: generation image: image invocation: invocation request: request ids: ids selection: selection meter: meter layout: layout [
	"The plaintext of a decision: the generation, the digests of the image and of the selection and page identifiers, the invocation and the request digest, and the selection bitmap."
	| bits directory |
	bits := self little: selection size: (ids size + 7) // 8.
	directory := bits, (ids inject: #[] into: [ :joined :id | joined, id ]).
	^ (self little: generation size: 8),
		(layout digestOf: image meter: meter),
		invocation, request,
		(layout digestOf: directory meter: meter),
		bits
]

{ #category : #building }
GtsV2StatePublication class >> initialBytes: layout meter: meter salt: salt [
	"An unpublished revision 2 image at generation zero, with both banks holding the initial image. Persist and verify it before exposure. salt is a block that answers 32 bytes of fresh randomness from the host's cryptographic source for each protected slot; it is not evaluated for a clear layout. Signals GtsV2StateUnsupported for a revision 1 layout and GtsV2StateCapacity when the meter or the key ledger refuses."
	| zero out ids pages |
	layout revision = 2 ifFalse: [ ^ GtsV2StateUnsupported new signal: 'revision 1 is read-only' ].
	meter debit: { #write -> layout size }.
	layout key ifNotNil: [ :key | key ledger reserveEncryptions: 2 * (layout pages size + 1) ].
	zero := ByteArray new: 32.
	out := WriteStream on: ByteArray new.
	out nextPutAll: layout prefix; nextPutAll: GtsV2StateLayout header.
	ids := OrderedCollection new.
	pages := layout parts: layout initial.
	layout banks doWithIndex: [ :slots :bank |
		slots allButLast with: pages do: [ :slot :page | | parts |
			parts := slot prepare: (ByteArray new: 8), page key: layout key meter: meter salt: (self freshSalt: salt layout: layout).
			bank = 1 ifTrue: [ ids add: parts last ].
			out nextPutAll: (slot envelope: parts) ].
		out nextPutAll: (slots last envelope: (slots last
			prepare: (self decision: 0 image: layout initial invocation: zero request: zero ids: ids selection: 0 meter: meter layout: layout)
			key: layout key meter: meter salt: (self freshSalt: salt layout: layout))) ].
	out nextPutAll: layout terminal.
	^ out contents
]

{ #category : #building }
GtsV2StatePublication class >> freshSalt: salt layout: layout [
	^ layout key ifNil: [ ByteArray new: 32 ] ifNotNil: [ :key | salt value ]
]

{ #category : #changes }
GtsV2StatePublication class >> replace: data start: start width: width value: value [
	"Set width bits of data, a ByteArray, from the 0-based bit start to the low width bits of the integer value."
	| left right shift mask prior merged |
	left := start // 8.
	right := (start + width + 7) // 8.
	shift := start \\ 8.
	mask := ((1 bitShift: width) - 1) bitShift: shift.
	prior := 0.
	right to: left + 1 by: -1 do: [ :index | prior := (prior bitShift: 8) + (data at: index) ].
	merged := (prior bitAnd: mask bitInvert) bitOr: ((value bitShift: shift) bitAnd: mask).
	1 to: right - left do: [ :index |
		data at: left + index put: ((merged bitShift: (index - 1) * -8) bitAnd: 255) ]
]

{ #category : #changes }
GtsV2StatePublication class >> apply: changes to: image layout: layout [
	"The image with the ordered field changes applied. A change is { key. index. option } where option is { 1 } to clear an element that has presence and { 2. octets } to set it. Signals GtsV2StateInvalid for any other change."
	| output last |
	GtsV2StateRecord require: (changes isArray and: [ changes size between: 1 and: 1024 ]).
	output := image copy.
	last := { 0. 0 }.
	changes do: [ :change | | parts key index option column start size value present |
		parts := GtsV2StateRecord fields: change size: 3.
		key := GtsV2StateRecord number: parts first.
		GtsV2StateRecord require: (layout fields includesKey: key).
		index := GtsV2StateRecord number: parts second.
		GtsV2StateRecord require: (last first < key or: [ last first = key and: [ last last < index ] ]).
		last := { key. index }.
		option := parts third.
		column := layout fields at: key.
		start := column address: index.
		size := (column width + 7) // 8.
		(option isArray and: [ option = #(1) ])
			ifTrue: [
				GtsV2StateRecord require: column presence notNil.
				value := 0.
				present := 0 ]
			ifFalse: [ | pair |
				pair := GtsV2StateRecord fields: option size: 2.
				GtsV2StateRecord require: (GtsV2StateRecord number: pair first) = 2.
				value := GtsV2StateLayout little: (GtsV2StateRecord octets: pair second size: size).
				column kind = #int
					ifTrue: [
						value >= (1 bitShift: column width - 1) ifTrue: [ value := value - (1 bitShift: size * 8) ].
						GtsV2StateRecord require: (value >= (1 bitShift: column width - 1) negated and: [ value < (1 bitShift: column width - 1) ]) ]
					ifFalse: [ GtsV2StateRecord require: value < (1 bitShift: column width) ].
				present := 1 ].
		self replace: output start: start width: column width value: value.
		column presence ifNotNil: [ :bit | self replace: output start: bit + index width: 1 value: present ] ].
	^ output
]

{ #category : #writing }
GtsV2StatePublication class >> write: parts of: slot to: file meter: meter [
	"Write the payload, the digest and the identifier of prepared parts into the slot."
	{ slot payloadAt -> parts second. slot digestAt -> parts first. slot idAt -> parts last }
		do: [ :each |
			meter debit: { #write -> each value size }.
			file write: each value at: each key ]
]

{ #category : #publishing }
GtsV2StatePublication class >> publishTo: file layout: layout current: current image: image invocation: invocation request: request meter: meter salt: salt [
	"Stage image over current under the exclusive lock of file. Answers { #committed. generation } or { #denied. nil }. Signals GtsV2StateIndeterminate when the readback does not confirm the publication."
	| generation selected dirty staged decision ids writes plain metadata checks verified |
	GtsV2StateRecord require: (image isKindOf: ByteArray).
	layout checkValues: image.
	generation := current generation + 1.
	selected := current selection.
	dirty := OrderedCollection new.
	staged := layout parts: image.
	(layout parts: current image) doWithIndex: [ :before :position | | after i |
		after := staged at: position.
		i := position - 1.
		before = after ifFalse: [
			selected := selected bitXor: (1 bitShift: i).
			dirty add: { i. (layout banks at: ((selected bitShift: i negated) bitAnd: 1) + 1) at: position. after } ] ].
	decision := (layout banks at: 2 - current bank) last.
	({ decision }, (dirty collect: [ :each | each second ]) asArray) do: [ :slot |
		((file permittedAt: slot payloadAt size: slot size)
			and: [ (file permittedAt: slot digestAt size: 32)
			and: [ file permittedAt: slot idAt size: 32 ] ])
			ifFalse: [ ^ { #denied. nil } ] ].
	layout key ifNotNil: [ :key | key ledger reserveEncryptions: dirty size + 1 ].
	writes := OrderedCollection new.
	ids := current identifiers asOrderedCollection.
	dirty do: [ :each | | parts |
		parts := each second
			prepare: (self little: generation size: 8), each third
			key: layout key meter: meter salt: (self freshSalt: salt layout: layout).
		ids at: each first + 1 put: parts last.
		writes add: { each second. parts } ].
	plain := self decision: generation image: image invocation: invocation request: request ids: ids selection: selected meter: meter layout: layout.
	metadata := decision prepare: plain key: layout key meter: meter salt: (self freshSalt: salt layout: layout).
	checks := layout banks first, { layout banks last last }.
	meter reserve: {
		#read -> (layout size * (writes isEmpty ifTrue: [ 1 ] ifFalse: [ 2 ])).
		#write -> ((writes inject: 0 into: [ :sum :each | sum + each first size + 64 ]) + decision size + 64).
		#crypto -> ((layout key ifNil: [ 2 ] ifNotNil: [ 8 ]) * checks size + 2).
		#hashed -> ((checks inject: 0 into: [ :sum :slot | sum + slot hashCost + slot protectionCost ])
			+ image size + (ids size * 32) + ((ids size + 7) // 8)) }.
	[
		writes ifNotEmpty: [
			writes do: [ :each | self write: each second of: each first to: file meter: meter ].
			file flush.
			verified := self snapshot: file layout: layout meter: meter.
			layout verifyStructure: verified.
			writes do: [ :each |
				GtsV2StateRecord require: (verified copyFrom: each first offset + 1 to: each first end) = (each first envelope: each second) ] ].
		self write: metadata of: decision to: file meter: meter.
		file flush.
		verified := layout recover: (self snapshot: file layout: layout meter: meter) meter: meter.
		GtsV2StateRecord require: (verified generation = generation
			and: [ verified invocation = invocation
			and: [ verified request = request
			and: [ verified image = image ] ] ]) ]
		on: GtsV2StateIo, GtsV2StateIncomplete, GtsV2StateInvalid, GtsV2StateCapacity, GtsV2StateOpaque
		do: [ :failure | ^ GtsV2StateIndeterminate reason: 'publication readback' ].
	^ { #committed. generation }
]

{ #category : #publishing }
GtsV2StatePublication class >> publish: storage layout: layout request: request meter: meter authorize: authorize dispatch: dispatch recoveryOnly: recoveryOnly salt: salt [
	"Publish an authorized canonical request or recover its existing decision. The request is the record { release. definition pin. expected generation. invocation. actor. audience. { kind. argument } } with kind 'changes' or 'invoke'. The host authenticates the actor, grants all field masks and checks currency in authorize, a block of the request that answers true to permit it. dispatch, a block of the current image that answers the staged image, must enforce the admitted guest contract, expose no side effects and return only the staged image; it may be nil, which refuses an invoke. salt answers 32 bytes of fresh randomness for each protected slot. Answers { outcome. generation } where the outcome is #committed, #denied, #mismatch, #conflict, #stale, #overflow or #indeterminate and the generation is nil unless committed. Signals GtsV2StateIndeterminate where publication or durability is uncertain; the retry must be recovery-only with unchanged bytes. Signals GtsV2StateUnsupported for a revision 1 layout or an invoke without a guest runtime, and the errors of recovery otherwise."
	| fields expected invocation command kind requestId zero |
	layout revision = 2 ifFalse: [ ^ GtsV2StateUnsupported new signal: 'migrate revision 1 before publication' ].
	GtsV2StateRecord require: (request isKindOf: ByteArray).
	fields := GtsV2StateRecord fields: (GtsV2StateRecord decode: request) size: 7.
	expected := GtsV2StateRecord number: (fields at: 3).
	invocation := GtsV2StateRecord octets: (fields at: 4).
	zero := ByteArray new: 32.
	GtsV2StateRecord require: invocation ~= zero.
	GtsV2StateRecord octets: (fields at: 5).
	GtsV2StateRecord octets: (fields at: 6).
	((GtsV2StateRecord octets: (fields at: 1)) = layout release
		and: [ (GtsV2StatePin parse: (fields at: 2)) = layout definition ])
		ifFalse: [ ^ { #mismatch. nil } ].
	command := GtsV2StateRecord fields: (fields at: 7) size: 2.
	kind := command first.
	GtsV2StateRecord require: (kind = 'invoke' or: [ kind = 'changes' ]).
	requestId := layout digestOf: request meter: meter.
	^ storage locked: true do: [ :file | | current image |
		(authorize value: request) == true ifFalse: [ ^ { #denied. nil } ].
		[ file flush ] on: GtsV2StateIo do: [ :failure |
			^ GtsV2StateIndeterminate reason: 'durability barrier' ].
		current := [ layout recover: (self snapshot: file layout: layout meter: meter) meter: meter ]
			on: GtsV2StateIncomplete, GtsV2StateInvalid, GtsV2StateCapacity, GtsV2StateIo, GtsV2StateOpaque
			do: [ :failure |
				recoveryOnly ifTrue: [ ^ GtsV2StateIndeterminate reason: 'retry verification' ].
				failure pass ].
		current invocation = invocation ifTrue: [
			current request = requestId ifFalse: [ ^ { #conflict. nil } ].
			current generation = (expected + 1) ifTrue: [ ^ { #committed. current generation } ].
			^ { #indeterminate. nil } ].
		recoveryOnly ifTrue: [ ^ { #indeterminate. nil } ].
		expected = current generation ifFalse: [ ^ { #stale. nil } ].
		expected = self maximumGeneration ifTrue: [ ^ { #overflow. nil } ].
		kind = 'changes'
			ifTrue: [ image := self apply: command second to: current image layout: layout ]
			ifFalse: [
				GtsV2StateRecord fields: command second size: 4.
				dispatch ifNil: [ ^ GtsV2StateUnsupported new signal: 'guest runtime unavailable' ].
				image := dispatch value: current image ].
		self publishTo: file layout: layout current: current image: image
			invocation: invocation request: requestId meter: meter salt: salt ]
]
