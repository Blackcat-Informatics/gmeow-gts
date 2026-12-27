"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateSlotTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #private }
GtsV2StateSlotTest >> protection: ledger [
	^ GtsV2StateProtection
		keyId: (ByteArray new: 32 withAll: 9)
		secret: (ByteArray new: 32 withAll: 5)
		ledger: ledger
]

{ #category : #private }
GtsV2StateSlotTest >> slotWith: protection [
	"The slot of bank 1 and index 3 at offset 10, with 5 bytes of plaintext."
	^ GtsV2StateSlot
		offset: 10 opener: (ByteArray new: 32 withAll: 1) release: (ByteArray new: 32 withAll: 2)
		definition: (GtsV2StatePin digest: (ByteArray new: 32 withAll: 3) length: 77)
		revision: 2 bank: 1 index: 3 plainSize: 5 protection: protection
]

{ #category : #private }
GtsV2StateSlotTest >> meter [
	^ GtsV2StateMeter read: 1000000 write: 1000000 hashed: 1000000 crypto: 1000000
]

{ #category : #private }
GtsV2StateSlotTest >> salt [
	^ (0 to: 31) asByteArray
]

{ #category : #private }
GtsV2StateSlotTest >> clear [
	^ #[7 8 9 10 11]
]

{ #category : #private }
GtsV2StateSlotTest >> fileOf: slot parts: parts [
	"A buffer that holds the frame of the slot at its offset."
	^ (ByteArray new: 10), (slot envelope: parts)
]

{ #category : #tests }
GtsV2StateSlotTest >> testClearSlotMatchesTheReferenceEngineAndRoundTrips [
	"The digest and envelope hash are the bytes that the Python engine writes for the same slot."
	| slot parts raw opened meter |
	slot := self slotWith: nil.
	meter := self meter.
	parts := slot prepare: self clear key: nil meter: meter salt: self salt.
	self assert: (GtsHex encode: parts first) equals: '79dae460fc05ed6df802f9049d8fe7d05bdb3394b39d69663588be2d06074ad0'.
	self assert: (GtsHex encode: parts last) equals: 'c18fd8cd6e74224324ece062dff7d1fe74fd41b6e4fcc9e926d363e5d12271c8'.
	raw := self fileOf: slot parts: parts.
	self assert: (GtsHex encode: (GtsV2SealedHash sha256: (raw copyFrom: 11 to: raw size))) equals: 'ed6f551ab8620f81aadce74fbd96fc4e9d674a2d5e938248ed917a1a23f401af'.
	self assert: raw size equals: slot end.
	slot checkShape: raw.
	opened := slot open: raw key: nil meter: meter.
	self assert: opened first equals: self clear.
	self assert: opened last equals: parts last
]

{ #category : #tests }
GtsV2StateSlotTest >> testProtectedSlotMatchesTheReferenceEngineAndItsCost [
	| ledger key slot parts meter raw |
	ledger := GtsV2StateCountingLedger new.
	key := self protection: ledger.
	slot := self slotWith: key.
	meter := self meter.
	parts := slot prepare: self clear key: key meter: meter salt: self salt.
	self assert: (GtsHex encode: parts first) equals: '1c1d8ff47ba8fbd551ee532bdc371c5b31591500d2de0d6cdf16288bd8b2953b'.
	self assert: (GtsHex encode: parts last) equals: 'ea1c4ae77773c396a4c5e2becdac568fac84b1898cfffefa32449fdefd11c713'.
	self assert: slot size equals: 336.
	self assert: meter crypto equals: 8.
	self assert: meter hashed equals: 1985.
	raw := self fileOf: slot parts: parts.
	self assert: (GtsHex encode: (GtsV2SealedHash sha256: (raw copyFrom: 11 to: raw size))) equals: '8d99c374c5f69d78e2dd881d86c1a926d17a5df024032450339e5fce71f8ddbe'
]

{ #category : #tests }
GtsV2StateSlotTest >> testProtectedOpenReleasesItsOwnReservation [
	| ledger key slot parts meter raw opened |
	ledger := GtsV2StateCountingLedger new.
	key := self protection: ledger.
	slot := self slotWith: key.
	meter := self meter.
	parts := slot prepare: self clear key: key meter: meter salt: self salt.
	raw := self fileOf: slot parts: parts.
	opened := slot open: raw key: key meter: meter.
	self assert: opened first equals: self clear.
	self assert: ledger failedOpens equals: 1.
	self assert: ledger released equals: 1.
	self assert: meter opened equals: 1.
	self assert: meter openedBytes equals: 336
]

{ #category : #tests }
GtsV2StateSlotTest >> testSlotOpenedWithTheWrongSecretFailsAndKeepsTheReservation [
	| ledger key wrong slot parts meter raw |
	ledger := GtsV2StateCountingLedger new.
	key := self protection: ledger.
	slot := self slotWith: key.
	meter := self meter.
	parts := slot prepare: self clear key: key meter: meter salt: self salt.
	raw := self fileOf: slot parts: parts.
	wrong := GtsV2StateProtection keyId: key keyId secret: (ByteArray new: 32 withAll: 6) ledger: ledger.
	self assert: (slot open: raw key: wrong meter: meter) isNil.
	self assert: ledger failedOpens equals: 1.
	self assert: ledger released equals: 0.
	self assert: meter opened equals: 0
]

{ #category : #tests }
GtsV2StateSlotTest >> testTamperedPayloadFailsBeforeAnyKeyUse [
	| ledger key slot parts meter raw |
	ledger := GtsV2StateCountingLedger new.
	key := self protection: ledger.
	slot := self slotWith: key.
	meter := self meter.
	parts := slot prepare: self clear key: key meter: meter salt: self salt.
	raw := self fileOf: slot parts: parts.
	raw at: slot payloadAt + 40 put: ((raw at: slot payloadAt + 40) bitXor: 1).
	self assert: (slot open: raw key: key meter: meter) isNil.
	self assert: ledger failedOpens equals: 0
]

{ #category : #tests }
GtsV2StateSlotTest >> testSlotRefusesProtectionThatDisagreesWithTheKey [
	| ledger key clearSlot protectedSlot clearRaw protectedRaw meter |
	ledger := GtsV2StateCountingLedger new.
	key := self protection: ledger.
	meter := self meter.
	clearSlot := self slotWith: nil.
	protectedSlot := self slotWith: key.
	clearRaw := self fileOf: clearSlot parts: (clearSlot prepare: self clear key: nil meter: meter salt: self salt).
	protectedRaw := self fileOf: protectedSlot parts: (protectedSlot prepare: self clear key: key meter: meter salt: self salt).
	self should: [ clearSlot open: clearRaw key: key meter: meter ] raise: GtsV2StateInvalid.
	self should: [ protectedSlot open: protectedRaw key: nil meter: meter ] raise: GtsV2StateInvalid.
	self should: [ clearSlot prepare: self clear key: key meter: meter salt: self salt ] raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateSlotTest >> testExhaustedLedgerOrMeterRefusesBeforeTheKeyIsUsed [
	| ledger key slot parts raw small |
	ledger := GtsV2StateCountingLedger new.
	key := self protection: ledger.
	slot := self slotWith: key.
	parts := slot prepare: self clear key: key meter: self meter salt: self salt.
	raw := self fileOf: slot parts: parts.
	small := GtsV2StateMeter read: 1000000 write: 1000000 hashed: 1000000 crypto: 4.
	self should: [ slot open: raw key: key meter: small ] raise: GtsV2StateCapacity.
	self assert: ledger failedOpens equals: 0.
	ledger exhaust.
	self should: [ slot open: raw key: key meter: self meter ] raise: GtsV2StateCapacity.
	self assert: ledger released equals: 0
]

{ #category : #tests }
GtsV2StateSlotTest >> testMeterRefusesAnOverdrawnChargeWithoutChargingIt [
	| meter |
	meter := GtsV2StateMeter read: 10 write: 10 hashed: 10 crypto: 10.
	meter debit: { #hashed -> 6 }.
	self should: [ meter debit: { #crypto -> 1. #hashed -> 5 } ] raise: GtsV2StateCapacity.
	self assert: meter hashed equals: 6.
	self assert: meter crypto equals: 0
]

{ #category : #tests }
GtsV2StateSlotTest >> testShapeCheckRefusesAChangedFixedByte [
	| slot raw |
	slot := self slotWith: nil.
	raw := self fileOf: slot parts: (slot prepare: self clear key: nil meter: self meter salt: self salt).
	slot checkShape: raw.
	raw at: slot end put: 1.
	self should: [ slot checkShape: raw ] raise: GtsV2StateInvalid.
	self should: [ slot checkShape: (raw copyFrom: 1 to: 40) ] raise: GtsV2StateInvalid
]
