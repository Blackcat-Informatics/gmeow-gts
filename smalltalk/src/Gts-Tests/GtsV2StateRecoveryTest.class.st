"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateRecoveryTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #private }
GtsV2StateRecoveryTest >> protection: ledger [
	^ GtsV2StateProtection
		keyId: (ByteArray new: 32 withAll: 9)
		secret: (ByteArray new: 32 withAll: 5)
		ledger: ledger
]

{ #category : #private }
GtsV2StateRecoveryTest >> meter [
	^ GtsV2StateMeter read: 1000000000 write: 1000000000 hashed: 1000000000 crypto: 1000000000
]

{ #category : #private }
GtsV2StateRecoveryTest >> invocation [
	^ ByteArray new: 32 withAll: 7
]

{ #category : #private }
GtsV2StateRecoveryTest >> generationZero: fixture layout: layout [
	"Both banks hold the initial page and its decision, as a fresh file does."
	| image |
	image := #[3].
	^ fixture
		file: layout
		pages: { { fixture page: 3 written: 0 }. { fixture page: 3 written: 0 } }
		decisions: { { 0. 0. ByteArray new: 32. image }. { 0. 0. ByteArray new: 32. image } }
]

{ #category : #private }
GtsV2StateRecoveryTest >> generationOne: fixture layout: layout value: value [
	"Bank 0 keeps generation zero and bank 1 holds generation one, which selects the page of bank 1."
	^ fixture
		file: layout
		pages: { { fixture page: 3 written: 0 }. { fixture page: value written: 1 } }
		decisions: { { 0. 0. ByteArray new: 32. #[3] }. { 1. 1. self invocation. (ByteArray with: value) } }
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testClearFileRecoversItsInitialGeneration [
	| fixture layout state |
	fixture := GtsV2StateWorkingFile key: nil.
	layout := fixture admit.
	state := layout recover: (self generationZero: fixture layout: layout) meter: self meter.
	self assert: state generation equals: 0.
	self assert: state image equals: #[3].
	self assert: state pageGenerations equals: #(0).
	self assert: state decisions size equals: 2.
	self assert: layout epoch equals: 0.
	self assert: layout size equals: (self generationZero: fixture layout: layout) size
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testNewerDecisionSelectsItsOwnPages [
	| fixture layout state |
	fixture := GtsV2StateWorkingFile key: nil.
	layout := fixture admit.
	state := layout recover: (self generationOne: fixture layout: layout value: 4) meter: self meter.
	self assert: state generation equals: 1.
	self assert: state bank equals: 1.
	self assert: state image equals: #[4].
	self assert: state selection equals: 1.
	self assert: state invocation equals: self invocation.
	self assert: state pageGenerations equals: #(1).
	self assert: (state decisions collect: [ :each | each first ]) equals: #(0 1)
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testOnlyTheSelectedPagesAreVerified [
	"A damaged page of the unselected bank leaves the selected generation recoverable; a damaged selected page does not."
	| fixture layout raw |
	fixture := GtsV2StateWorkingFile key: nil.
	layout := fixture admit.
	raw := self generationOne: fixture layout: layout value: 4.
	raw at: (layout banks first first payloadAt + 1) put: 255.
	self assert: (layout recover: raw meter: self meter) image equals: #[4].
	raw at: (layout banks last first payloadAt + 1) put: 255.
	self should: [ layout recover: raw meter: self meter ] raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testGenerationGapIsRefused [
	| fixture layout raw |
	fixture := GtsV2StateWorkingFile key: nil.
	layout := fixture admit.
	raw := fixture
		file: layout
		pages: { { fixture page: 3 written: 0 }. { fixture page: 4 written: 2 } }
		decisions: { { 0. 0. ByteArray new: 32. #[3] }. { 2. 1. self invocation. #[4] } }.
	self should: [ layout recover: raw meter: self meter ] raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testNoIntactDecisionIsRefused [
	| fixture layout raw |
	fixture := GtsV2StateWorkingFile key: nil.
	layout := fixture admit.
	raw := self generationZero: fixture layout: layout.
	layout banks do: [ :bank | raw at: bank last payloadAt + 1 put: ((raw at: bank last payloadAt + 1) bitXor: 1) ].
	self should: [ layout recover: raw meter: self meter ] raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testImageValueOutsideItsRangeIsRefusedOnRecovery [
	"The schema bounds the field at 5; the digests of a generation that stores 9 are all consistent."
	| fixture layout |
	fixture := GtsV2StateWorkingFile key: nil.
	layout := fixture admit.
	self
		should: [ layout recover: (self generationOne: fixture layout: layout value: 9) meter: self meter ]
		raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testIncompleteAndMisshapenFilesAreDistinguished [
	| fixture layout raw |
	fixture := GtsV2StateWorkingFile key: nil.
	layout := fixture admit.
	raw := self generationZero: fixture layout: layout.
	self should: [ layout recover: (raw copyFrom: 1 to: raw size - 1) meter: self meter ] raise: GtsV2StateIncomplete.
	self should: [ layout recover: raw, #[0] meter: self meter ] raise: GtsV2StateInvalid.
	raw at: 1 put: 99.
	self should: [ layout recover: raw meter: self meter ] raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testPrivateFileRecoversWithItsKeyAndRefusesAnotherAsOpaque [
	| ledger key fixture layout state wrong |
	ledger := GtsV2StateCountingLedger new.
	key := self protection: ledger.
	fixture := GtsV2StateWorkingFile key: key.
	layout := fixture admit.
	state := layout recover: (self generationOne: fixture layout: layout value: 4) meter: self meter.
	self assert: state image equals: #[4].
	self assert: ledger failedOpens equals: ledger released.
	self assert: ledger released > 0.
	self should: [ fixture admitWith: nil ] raise: GtsV2StateOpaque.
	wrong := GtsV2StateProtection keyId: (ByteArray new: 32 withAll: 1) secret: key secret ledger: ledger.
	self should: [ fixture admitWith: wrong ] raise: GtsV2StateOpaque
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testPrivateFileOpenedWithAWrongSecretHasNoIntactDecision [
	"The key names the definition but its secret is not the one that sealed the pages; both reservations stay taken."
	| ledger key fixture raw wrong |
	ledger := GtsV2StateCountingLedger new.
	key := self protection: ledger.
	fixture := GtsV2StateWorkingFile key: key.
	raw := self generationZero: fixture layout: fixture admit.
	wrong := GtsV2StateProtection keyId: key keyId secret: (ByteArray new: 32 withAll: 6) ledger: ledger.
	self
		should: [ (fixture admitWith: wrong) recover: raw meter: self meter ]
		raise: GtsV2StateInvalid.
	self assert: ledger failedOpens equals: 2.
	self assert: ledger released equals: 0
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testRecoveryRefusesAFileOfAnotherInstance [
	"A layout of another instance fixes other slot identities, so the shapes of this file no longer match."
	| fixture layout raw other otherLayout |
	fixture := GtsV2StateWorkingFile key: nil.
	layout := fixture admit.
	raw := self generationZero: fixture layout: layout.
	other := GtsV2StateWorkingFile key: nil.
	other instance: (ByteArray new: 32 withAll: 4) epoch: 0 migration: #(1).
	otherLayout := other admit.
	self assert: otherLayout size equals: layout size.
	self should: [ otherLayout recover: raw meter: self meter ] raise: GtsV2StateInvalid
]

{ #category : #private }
GtsV2StateRecoveryTest >> continuationOf: previous instance: instance epoch: epoch migrationPins: pins [
	"The layout of a definition of the given instance and epoch that follows previous, a fixture of epoch zero."
	| fixture predecessorPin manifest record |
	fixture := GtsV2StateWorkingFile key: nil.
	predecessorPin := previous definition.
	fixture assets addAll: previous assets.
	manifest := GtsV2StatePin of: #[9 9 9].
	record := fixture asset: (GtsCborWriter encode: {
		pins first record. pins last record. (GtsV2StatePin of: #[3]) record }).
	fixture instance: instance epoch: epoch migration: { 2. record record }.
	^ { fixture. predecessorPin. manifest }
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testEpochOneContinuesItsPredecessorAndBindsItsPins [
	| previous predecessorPin manifest built layout |
	previous := GtsV2StateWorkingFile key: nil.
	predecessorPin := previous definition.
	manifest := GtsV2StatePin of: #[9 9 9].
	built := self
		continuationOf: previous instance: (ByteArray new: 32 withAll: 5) epoch: 1
		migrationPins: { predecessorPin. manifest }.
	layout := built first admit: built first definition predecessor: { predecessorPin. manifest }.
	self assert: layout epoch equals: 1
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testContinuationRefusesAnotherInstanceOrAnEpochThatIsNotNext [
	| previous predecessorPin manifest built |
	previous := GtsV2StateWorkingFile key: nil.
	predecessorPin := previous definition.
	manifest := GtsV2StatePin of: #[9 9 9].
	built := self
		continuationOf: previous instance: (ByteArray new: 32 withAll: 4) epoch: 1
		migrationPins: { predecessorPin. manifest }.
	self
		should: [ built first admit: built first definition predecessor: { predecessorPin. manifest } ]
		raise: GtsV2StateContinuation.
	built := self
		continuationOf: previous instance: (ByteArray new: 32 withAll: 5) epoch: 2
		migrationPins: { predecessorPin. manifest }.
	self
		should: [ built first admit: built first definition predecessor: { predecessorPin. manifest } ]
		raise: GtsV2StateContinuation.
	self
		should: [ previous admit: previous definition predecessor: { predecessorPin. manifest } ]
		raise: GtsV2StateContinuation
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testMigrationRefusesPinsOfAnotherPredecessor [
	| previous predecessorPin manifest built |
	previous := GtsV2StateWorkingFile key: nil.
	predecessorPin := previous definition.
	manifest := GtsV2StatePin of: #[9 9 9].
	built := self
		continuationOf: previous instance: (ByteArray new: 32 withAll: 5) epoch: 1
		migrationPins: { predecessorPin. GtsV2StatePin of: #[1 1 1] }.
	self
		should: [ built first admit: built first definition predecessor: { predecessorPin. manifest } ]
		raise: GtsV2StateMigration
]

{ #category : #tests }
GtsV2StateRecoveryTest >> testMigratedDefinitionWithoutAnAdmittedPredecessorIsUnsupported [
	| previous predecessorPin manifest built |
	previous := GtsV2StateWorkingFile key: nil.
	predecessorPin := previous definition.
	manifest := GtsV2StatePin of: #[9 9 9].
	built := self
		continuationOf: previous instance: (ByteArray new: 32 withAll: 5) epoch: 1
		migrationPins: { predecessorPin. manifest }.
	self
		should: [ built first admit: built first definition predecessor: nil ]
		raise: GtsV2StateUnsupported
]
