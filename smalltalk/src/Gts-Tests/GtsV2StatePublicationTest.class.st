"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StatePublicationTest,
	#superclass : #TestCase,
	#instVars : [ 'ledger', 'salts' ],
	#category : #'Gts-Tests'
}

{ #category : #private }
GtsV2StatePublicationTest >> corpus: name [
	^ ('/workspace/vectors/v2/P12/', name) asFileReference binaryReadStreamDo: [ :stream | stream upToEnd ]
]

{ #category : #private }
GtsV2StatePublicationTest >> meter [
	^ GtsV2StateMeter read: 65536 write: 65536 hashed: 65536 crypto: 256
]

{ #category : #private }
GtsV2StatePublicationTest >> publicationCase: private [
	^ ((STONJSON fromString: ('/workspace/vectors/v2/P12/publication.json' asFileReference contents)) at: 'cases') at: (private ifTrue: [ 2 ] ifFalse: [ 1 ])
]

{ #category : #private }
GtsV2StatePublicationTest >> nextSalt [
	"The salts of the corpus: the byte 1, 2, ... repeated 32 times."
	salts := (salts ifNil: [ 0 ]) + 1.
	^ ByteArray new: 32 withAll: salts
]

{ #category : #private }
GtsV2StatePublicationTest >> layoutOf: private revision: revision [
	"The layout of the release that the first corpus file of a publication case carries."
	| case raw decoded key |
	case := self publicationCase: private.
	raw := self corpus: (case at: 'input_file').
	decoded := GtsV2StateRecord decode: (GtsHex decode: (case at: 'request_hex')).
	ledger := GtsV2StateCountingLedger new.
	key := private ifTrue: [
		GtsV2StateProtection keyId: (ByteArray new: 32 withAll: 32) secret: (ByteArray new: 32 withAll: 48) ledger: ledger ].
	^ GtsV2StateRelease
		admitLayout: (raw copyFrom: 1 to: (private ifTrue: [ 1603 ] ifFalse: [ 1567 ]))
		release: decoded first definition: (GtsV2StatePin parse: decoded second)
		capacity: GtsV2ReadCapacity default maxElements: 64 key: key revision: revision predecessor: nil
]

{ #category : #private }
GtsV2StatePublicationTest >> request: private [
	^ GtsHex decode: ((self publicationCase: private) at: 'request_hex')
]

{ #category : #private }
GtsV2StatePublicationTest >> run: disk layout: layout request: request meter: meter recoveryOnly: recoveryOnly [
	^ GtsV2StatePublication
		publish: disk layout: layout request: request meter: meter
		authorize: [ :candidate | candidate = request ] dispatch: nil
		recoveryOnly: recoveryOnly salt: [ self nextSalt ]
]

{ #category : #private }
GtsV2StatePublicationTest >> run: disk layout: layout request: request [
	^ self run: disk layout: layout request: request meter: self meter recoveryOnly: false
]

{ #category : #private }
GtsV2StatePublicationTest >> clearDisk [
	| layout |
	layout := self layoutOf: false revision: 2.
	^ { GtsV2StateDisk on: (self corpus: 'clear-0.gts'). layout. self request: false }
]

{ #category : #private }
GtsV2StatePublicationTest >> assertExactPublication: private reading: reading [
	"Publication writes the bytes of the corpus and meters exactly what the corpus states."
	| case layout disk request usage state |
	case := self publicationCase: private.
	layout := self layoutOf: private revision: 2.
	disk := GtsV2StateDisk on: (self corpus: (case at: 'input_file')).
	request := self request: private.
	self
		assert: (GtsV2StatePublication initialBytes: layout meter: self meter salt: [ self nextSalt ])
		equals: disk data.
	self assert: layout reserved equals: ((case at: 'result') at: 'reserved').
	usage := self meter.
	self
		assert: (self run: disk layout: layout request: request meter: usage recoveryOnly: false)
		equals: { #committed. 1 }.
	self assert: { usage read. usage hashed. usage crypto } equals: reading.
	self assert: disk written equals: usage write.
	self assert: usage write equals: ((case at: 'result') at: 'written').
	self assert: disk data equals: (self corpus: ((case at: 'result') at: 'file')).
	state := GtsV2StatePublication recover: disk layout: layout meter: self meter freeze: true.
	self assert: (state image copyFrom: 31 to: 32) equals: #[46 0].
	self assert: state pageGenerations equals: #(1 0).
	self assert: state selection equals: 1.
	self assert: (GtsHex encode: state request) equals: (case at: 'request_digest').
	self
		assert: (self run: disk layout: layout request: request meter: self meter recoveryOnly: true)
		equals: { #committed. 1 }.
	self assert: disk written equals: usage write
]

{ #category : #tests }
GtsV2StatePublicationTest >> testClearPublicationReproducesTheCorpusFile [
	self assertExactPublication: false reading: #(9648 3369 27)
]

{ #category : #tests }
GtsV2StatePublicationTest >> testPrivatePublicationReproducesTheCorpusFileAndSpendsItsEncryptions [
	self assertExactPublication: true reading: #(14148 20636 87).
	self assert: ledger encryptions equals: 8.
	self assert: ledger failedOpens equals: ledger released
]

{ #category : #tests }
GtsV2StatePublicationTest >> testFrozenManifestEncodesTheObservationInTheOrderOfP12 [
	| one |
	one := [ :byte | ByteArray new: 32 withAll: byte ].
	self
		assert: (GtsHex encode: (GtsV2StatePublication
			frozenManifest: (one value: 1) definition: (GtsV2StatePin digest: (one value: 2) length: 10)
			instance: (one value: 3) epoch: 4 schema: (GtsV2StatePin digest: (one value: 5) length: 11)
			placement: (GtsV2StatePin digest: (one value: 6) length: 12) generation: 7
			image: (GtsV2StatePin digest: (one value: 8) length: 13)))
		equals: '8c71677473322066726f7a656e2073746174650158200101010101010101010101010101010101010101010101010101010101010101828201582002020202020202020202020202020202020202020202020202020202020202020a5820030303030303030303030303030303030303030303030303030303030303030304828201582005050505050505050505050505050505050505050505050505050505050505050b828201582006060606060606060606060606060606060606060606060606060606060606060c07828201582008080808080808080808080808080808080808080808080808080808080808080d81018101'
]

{ #category : #tests }
GtsV2StatePublicationTest >> testFreezeObservesTheImageBeforeAndAfterAnUpdateAndTheSignedManifest [
	| parts disk layout request before after manifest |
	parts := self clearDisk.
	disk := parts first.
	layout := parts second.
	request := parts last.
	before := GtsV2StatePublication freezeBlobs: disk layout: layout meter: self meter.
	self assert: (self run: disk layout: layout request: request) equals: { #committed. 1 }.
	after := GtsV2StatePublication freezeBlobs: disk layout: layout meter: self meter.
	self assert: (before first copyFrom: 31 to: 32) equals: #[44 0].
	self assert: before first equals: layout initial.
	self assert: after first ~= before first.
	"The manifest of the first observation is the one the signed history of the corpus holds."
	manifest := before last.
	self assert: ((self corpus: 'validation.gts') asString includesSubstring: manifest asString).
	self assert: (GtsV2StateRecord decode: after last) ninth equals: 1.
	self
		assert: (GtsV2StatePin parse: ((GtsV2StateRecord decode: after last) at: 10))
		equals: (GtsV2StatePin of: after first)
]

{ #category : #tests }
GtsV2StatePublicationTest >> testBarrierFailureNeverReplaysAWrite [
	"A failed barrier is uncertain; recovery-only retry decides from the file and never writes."
	#(#(2 0) #(3 1)) do: [ :pair | | parts disk layout request kept |
		parts := self clearDisk.
		disk := parts first.
		layout := parts second.
		request := parts last.
		disk failBarrier: pair first.
		self should: [ self run: disk layout: layout request: request ] raise: GtsV2StateIndeterminate.
		kept := disk written.
		self
			assert: (self run: disk layout: layout request: request meter: self meter recoveryOnly: true)
			equals: (pair last = 1 ifTrue: [ { #committed. 1 } ] ifFalse: [ { #indeterminate. nil } ]).
		self assert: (GtsV2StatePublication recover: disk layout: layout meter: self meter freeze: false) generation equals: pair last.
		self assert: disk written equals: kept ]
]

{ #category : #tests }
GtsV2StatePublicationTest >> testShortExtentIsIncompleteAndAnInterruptedTwoPageUpdateLeavesTheOldImage [
	| parts disk layout request changes |
	parts := self clearDisk.
	disk := parts first.
	layout := parts second.
	request := parts last.
	self
		should: [ GtsV2StatePublication recover: (GtsV2StateDisk on: (disk data copyFrom: 1 to: layout banks last first offset)) layout: layout meter: self meter freeze: false ]
		raise: GtsV2StateIncomplete.
	changes := GtsV2StateRecord decode: request.
	changes at: 7 put: { 'changes'. (changes last last copyWith: { 2. 16. { 2. #[17 0] } }) }.
	disk failBarrier: 2.
	self
		should: [ self run: disk layout: layout request: (GtsCborWriter encode: changes) ]
		raise: GtsV2StateIndeterminate.
	self
		assert: disk written
		equals: ((layout banks last allButLast) inject: 0 into: [ :sum :slot | sum + slot size + 64 ]).
	self
		assert: (GtsV2StatePublication recover: disk layout: layout meter: self meter freeze: false) image
		equals: layout initial
]

{ #category : #tests }
GtsV2StatePublicationTest >> testSecondUpdateMixesBanksAndAStaleRequestIsRefused [
	| parts disk layout request second usage state |
	parts := self clearDisk.
	disk := parts first.
	layout := parts second.
	request := parts last.
	self run: disk layout: layout request: request.
	second := GtsV2StateRecord decode: request.
	second at: 3 put: 1; at: 4 put: (ByteArray new: 32 withAll: 78).
	second at: 7 put: { 'changes'. { { 2. 16. { 2. #[17 0] } } } }.
	usage := self meter.
	self
		assert: (self run: disk layout: layout request: (GtsCborWriter encode: second) meter: usage recoveryOnly: false)
		equals: { #committed. 2 }.
	self assert: usage write equals: 341.
	state := GtsV2StatePublication recover: disk layout: layout meter: self meter freeze: false.
	self assert: state selection equals: 3.
	self assert: state pageGenerations equals: #(1 2).
	self assert: (self run: disk layout: layout request: request) equals: { #stale. nil }.
	disk data at: layout banks last first payloadAt + 1 put: ((disk data at: layout banks last first payloadAt + 1) bitXor: 1).
	self should: [ GtsV2StatePublication recover: disk layout: layout meter: self meter freeze: false ] raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StatePublicationTest >> testRefusalsComeBeforeAnyWrite [
	"A meter that cannot cover the write, a denial and a fence all leave the file untouched."
	| parts disk layout request |
	parts := self clearDisk.
	disk := parts first.
	layout := parts second.
	request := parts last.
	self
		should: [ self run: disk layout: layout request: request
			meter: (GtsV2StateMeter read: 65536 write: 336 hashed: 65536 crypto: 256) recoveryOnly: false ]
		raise: GtsV2StateCapacity.
	self
		should: [ self run: disk layout: layout request: request
			meter: (GtsV2StateMeter read: layout size write: 337 hashed: 65536 crypto: 256) recoveryOnly: false ]
		raise: GtsV2StateCapacity.
	self
		assert: (GtsV2StatePublication
			publish: disk layout: layout request: request meter: self meter
			authorize: [ :candidate | false ] dispatch: nil recoveryOnly: false salt: [ self nextSalt ])
		equals: { #denied. nil }.
	disk denyBelow: layout banks last last offset.
	self assert: (self run: disk layout: layout request: request) equals: { #denied. nil }.
	self assert: disk written equals: 0
]

{ #category : #tests }
GtsV2StatePublicationTest >> testTwoClientsAndAPresentZero [
	"A stale second client is refused; setting a field with presence to zero makes it present."
	| parts disk layout request second image |
	parts := self clearDisk.
	disk := parts first.
	layout := parts second.
	request := parts last.
	second := GtsV2StateRecord decode: request.
	second at: 4 put: (ByteArray new: 32 withAll: 78).
	second at: 7 put: { 'changes'. { { 1. 7. { 2. (ByteArray new: 2) } } } }.
	self assert: (self run: disk layout: layout request: (GtsCborWriter encode: second)) equals: { #committed. 1 }.
	self assert: (self run: disk layout: layout request: request) equals: { #stale. nil }.
	image := (GtsV2StatePublication recover: disk layout: layout meter: self meter freeze: false) image.
	self assert: ((layout fields at: 1) decode: layout initial at: 7) isNil.
	self assert: ((layout fields at: 1) decode: image at: 7) equals: 0.
	self assert: (image at: 129) equals: 128
]

{ #category : #tests }
GtsV2StatePublicationTest >> testRevisionOneIsReadOnly [
	| layout disk request |
	layout := self layoutOf: false revision: 1.
	disk := GtsV2StateDisk on: (self corpus: 'clear-0.gts').
	request := self request: false.
	self
		should: [ GtsV2StatePublication initialBytes: layout meter: self meter salt: [ self nextSalt ] ]
		raise: GtsV2StateUnsupported.
	self should: [ self run: disk layout: layout request: request ] raise: GtsV2StateUnsupported.
	self assert: disk written equals: 0
]

{ #category : #tests }
GtsV2StatePublicationTest >> testPrivateReleaseIsOpaqueWithoutItsKeyAndAnExhaustedLedgerRefusesBeforeOpening [
	| layout disk |
	self
		should: [ GtsV2StateRelease
			admitLayout: ((self corpus: 'private-0.gts') copyFrom: 1 to: 1603)
			release: (GtsV2StateRecord decode: (self request: true)) first
			definition: (GtsV2StatePin parse: (GtsV2StateRecord decode: (self request: true)) second)
			capacity: GtsV2ReadCapacity default maxElements: 64 key: nil revision: 2 predecessor: nil ]
		raise: GtsV2StateOpaque.
	layout := self layoutOf: true revision: 2.
	disk := GtsV2StateDisk on: (self corpus: 'private-0.gts').
	ledger exhaust.
	self
		should: [ GtsV2StatePublication recover: disk layout: layout meter: self meter freeze: false ]
		raise: GtsV2StateCapacity.
	self assert: disk written equals: 0
]

{ #category : #tests }
GtsV2StatePublicationTest >> testFileAdapterFencesWritesAndPublishesThroughALockedDescriptor [
	| parts layout request reference fence file |
	parts := self clearDisk.
	layout := parts second.
	request := parts last.
	reference := FileLocator temp / 'gts-state-file-test.gts'.
	reference ensureDelete.
	reference binaryWriteStreamDo: [ :stream | stream nextPutAll: parts first data ].
	[ fence := layout banks last last offset.
	file := GtsV2StateFile path: reference fullName supportsPublication: [ :descriptor | true ]
		allowed: [ :descriptor :offset :size | offset < fence ].
	self assert: (self run: file layout: layout request: request) equals: { #denied. nil }.
	self assert: (reference binaryReadStreamDo: [ :stream | stream upToEnd ]) equals: parts first data.
	file := GtsV2StateFile path: reference fullName supportsPublication: [ :descriptor | true ]
		allowed: [ :descriptor :offset :size | true ].
	self assert: (self run: file layout: layout request: request) equals: { #committed. 1 }.
	self
		assert: (reference binaryReadStreamDo: [ :stream | stream upToEnd ])
		equals: (self corpus: 'clear-1.gts') ]
		ensure: [ reference ensureDelete ]
]

{ #category : #tests }
GtsV2StatePublicationTest >> testFileAdapterRefusesStorageThatLacksTheContractBeforeReading [
	| parts layout reference |
	parts := self clearDisk.
	layout := parts second.
	reference := FileLocator temp / 'gts-state-file-refused.gts'.
	reference ensureDelete.
	reference binaryWriteStreamDo: [ :stream | stream nextPutAll: parts first data ].
	[ self
		should: [ GtsV2StatePublication
			recover: (GtsV2StateFile path: reference fullName supportsPublication: [ :descriptor | false ]
				allowed: [ :descriptor :offset :size | true ])
			layout: layout meter: self meter freeze: false ]
		raise: GtsV2StateUnsupported.
	self
		should: [ GtsV2StatePublication
			recover: (GtsV2StateFile path: (reference parent / 'absent.gts') fullName supportsPublication: [ :descriptor | true ]
				allowed: [ :descriptor :offset :size | true ])
			layout: layout meter: self meter freeze: false ]
		raise: GtsV2StateUnsupported ]
		ensure: [ reference ensureDelete ]
]
