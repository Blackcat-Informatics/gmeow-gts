"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateSlot,
	#superclass : #Object,
	#instVars : [ 'offset', 'prefix', 'middle', 'plainSize', 'size', 'opener', 'aad' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateSlot class >> offset: offset opener: opener release: release definition: definition revision: revision bank: bank index: index plainSize: plainSize protection: protection [
	"The fixed frame at the 0-based offset that holds plainSize bytes of plaintext in the slot of bank and index. definition is a GtsV2StatePin and protection a GtsV2StateProtection or nil for a clear definition."
	| size content head prefix middle aad |
	size := protection isNil
		ifTrue: [ plainSize ]
		ifFalse: [ (plainSize + 255) // 256 * 256 + 80 ].
	content := { revision. release. definition record. bank. index. size }.
	prefix := #[139 2 23 244 245], (GtsCborWriter encode: content), (GtsCborWriter encode: size), #[88 32].
	head := GtsCborWriter encode: size.
	middle := #[129 1], (ByteArray with: ((head at: 1) bitOr: 64)), (head copyFrom: 2 to: head size).
	aad := protection isNil
		ifTrue: [ #[] ]
		ifFalse: [ GtsCborWriter encode: { 'gts2 private page'. opener. content. protection keyId } ].
	^ self new setOffset: offset prefix: prefix middle: middle plainSize: plainSize size: size opener: opener aad: aad
]

{ #category : #initialization }
GtsV2StateSlot >> setOffset: anOffset prefix: aPrefix middle: aMiddle plainSize: plain size: stored opener: anOpener aad: data [
	offset := anOffset.
	prefix := aPrefix.
	middle := aMiddle.
	plainSize := plain.
	size := stored.
	opener := anOpener.
	aad := data
]

{ #category : #accessing }
GtsV2StateSlot >> offset [
	^ offset
]

{ #category : #accessing }
GtsV2StateSlot >> plainSize [
	"The length of the plaintext."
	^ plainSize
]

{ #category : #accessing }
GtsV2StateSlot >> size [
	"The length of the stored payload."
	^ size
]

{ #category : #accessing }
GtsV2StateSlot >> digestAt [
	^ offset + prefix size
]

{ #category : #accessing }
GtsV2StateSlot >> payloadAt [
	^ self digestAt + 32 + middle size
]

{ #category : #accessing }
GtsV2StateSlot >> idAt [
	^ self payloadAt + size + 2
]

{ #category : #accessing }
GtsV2StateSlot >> end [
	"The 0-based offset just after the frame."
	^ self idAt + 33
]

{ #category : #private }
GtsV2StateSlot >> area: raw from: first to: end [
	"The bytes of raw from the 0-based first up to end; signals GtsV2StateInvalid outside raw."
	GtsV2StateRecord require: (first >= 0 and: [ first <= end and: [ end <= raw size ] ]).
	^ raw copyFrom: first + 1 to: end
]

{ #category : #validation }
GtsV2StateSlot >> checkShape: raw [
	"Require the fixed bytes of the frame around its payload; signals GtsV2StateInvalid when one differs."
	GtsV2StateRecord require: (self area: raw from: offset to: self digestAt) = prefix.
	GtsV2StateRecord require: (self area: raw from: self digestAt + 32 to: self payloadAt) = middle.
	GtsV2StateRecord require: (self area: raw from: self idAt - 2 to: self idAt) = #[88 32].
	GtsV2StateRecord require: (self area: raw from: self end - 1 to: self end) = #[128]
]

{ #category : #costs }
GtsV2StateSlot >> hashCost [
	"P1 frame hashes include the record head, opener and six identity fields."
	^ size + 35 + prefix size - 2 + 32
]

{ #category : #costs }
GtsV2StateSlot >> protectionCost [
	"HKDF extract, three expand blocks, AEAD and the outer commitment."
	aad isEmpty ifTrue: [ ^ 0 ].
	^ 32 + (3 * (aad size + 1)) + 64 + aad size + size - 80 + aad size + size - 32
]

{ #category : #private }
GtsV2StateSlot >> keysOf: secret salt: salt meter: meter [
	"The 76 bytes of key material: the cipher key, the nonce and the commitment key."
	meter debit: { #crypto -> 4. #hashed -> (32 + (3 * (aad size + 1)) + 64) }.
	^ GtsV2SealedHash
		hkdfExpand: (GtsV2SealedHash hkdfExtractSalt: salt input: secret)
		info: aad
		length: 76
]

{ #category : #private }
GtsV2StateSlot >> identityOf: stored meter: meter [
	"The payload digest and the frame identifier of a stored payload."
	| digest fields |
	meter debit: { #hashed -> self hashCost. #crypto -> 2 }.
	digest := GtsBlake3 deriveWith: 'gts2 payload' bytes: stored.
	fields := (prefix copyFrom: 3 to: prefix size), digest.
	^ { digest. GtsBlake3 deriveWith: 'gts2 frame' prefix: #[135 88 32], opener bytes: fields from: 1 to: fields size + 1 }
]

{ #category : #private }
GtsV2StateSlot >> equalInConstantTime: left to: right [
	| difference |
	left size = right size ifFalse: [ ^ false ].
	difference := 0.
	1 to: left size do: [ :index | difference := difference bitOr: ((left at: index) bitXor: (right at: index)) ].
	^ difference = 0
]

{ #category : #opening }
GtsV2StateSlot >> open: raw key: key meter: meter [
	"Answer { plaintext. identifier } of the slot in raw, or nil for a failed integrity check, never for a denied read. Signals GtsV2StateCapacity when the meter or the ledger refuses and GtsV2StateInvalid when the slot lies outside raw or its protection disagrees with key, a GtsV2StateProtection or nil."
	| stored identity material tag clear |
	stored := self area: raw from: self payloadAt to: self idAt - 2.
	identity := self identityOf: stored meter: meter.
	((identity first = (self area: raw from: self digestAt to: self digestAt + 32)) and: [
		identity last = (self area: raw from: self idAt to: self idAt + 32) ]) ifFalse: [ ^ nil ].
	key ifNil: [
		GtsV2StateRecord require: aad isEmpty.
		^ { stored. identity last } ].
	GtsV2StateRecord require: aad isNotEmpty.
	meter reserve: { #crypto -> 6. #hashed -> self protectionCost }.
	key ledger reserveFailedOpen.
	material := self keysOf: key secret salt: (stored copyFrom: 1 to: 32) meter: meter.
	meter debit: { #crypto -> 1. #hashed -> (aad size + size - 32) }.
	tag := GtsV2SealedHash
		hmacSha256Key: (material copyFrom: 45 to: 76)
		message: aad, (stored copyFrom: 1 to: stored size - 32).
	(self equalInConstantTime: tag to: (stored copyFrom: stored size - 31 to: stored size)) ifFalse: [ ^ nil ].
	meter debit: { #crypto -> 1. #hashed -> (aad size + size - 80) }.
	clear := GtsV2AesGcmSiv
		decrypt: (stored copyFrom: 33 to: stored size - 32)
		key: (material copyFrom: 1 to: 32)
		nonce: (material copyFrom: 33 to: 44)
		additionalData: aad.
	clear ifNil: [ ^ nil ].
	((clear copyFrom: plainSize + 1 to: clear size) allSatisfy: [ :byte | byte = 0 ]) ifFalse: [ ^ nil ].
	key ledger releaseSuccessfulOpen.
	meter countOpen: size.
	^ { clear copyFrom: 1 to: plainSize. identity last }
]

{ #category : #preparing }
GtsV2StateSlot >> prepare: clear key: key meter: meter salt: salt [
	"Answer { digest. stored. identifier } for clear after the caller reserves the whole transaction's encryptions. salt is 32 bytes of fresh randomness from the host's cryptographic source; it is unused for a clear slot. Signals GtsV2StateInvalid when clear or key does not fit the slot and GtsV2StateCapacity when the meter refuses."
	| stored material sealed identity |
	GtsV2StateRecord require: (clear size = plainSize and: [ aad isEmpty = key isNil ]).
	stored := clear.
	key ifNotNil: [
		GtsV2StateRecord require: salt size = 32.
		meter reserve: { #crypto -> 8. #hashed -> (self protectionCost + self hashCost) }.
		material := self keysOf: key secret salt: salt meter: meter.
		meter debit: { #crypto -> 1. #hashed -> (aad size + size - 80) }.
		sealed := GtsV2AesGcmSiv
			encrypt: clear, (ByteArray new: size - 80 - clear size)
			key: (material copyFrom: 1 to: 32)
			nonce: (material copyFrom: 33 to: 44)
			additionalData: aad.
		meter debit: { #crypto -> 1. #hashed -> (aad size + size - 32) }.
		stored := salt, sealed, (GtsV2SealedHash
			hmacSha256Key: (material copyFrom: 45 to: 76)
			message: aad, salt, sealed) ].
	identity := self identityOf: stored meter: meter.
	^ { identity first. stored. identity last }
]

{ #category : #preparing }
GtsV2StateSlot >> envelope: parts [
	"The bytes of the frame for the parts answered by prepare:key:meter:salt:."
	^ prefix, parts first, middle, parts second, #[88 32], parts last, #[128]
]
