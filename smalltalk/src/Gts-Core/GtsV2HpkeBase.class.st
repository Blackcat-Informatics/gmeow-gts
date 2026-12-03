"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2HpkeBase,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2HpkeBase class >> suiteIdentifier [
	"HPKE, KEM 0x647A (X-Wing), KDF 0x0001 (HKDF-SHA256), AEAD 0x0002 (AES-256-GCM)."
	^ #[16r48 16r50 16r4B 16r45 16r64 16r7A 0 1 0 2]
]

{ #category : #private }
GtsV2HpkeBase class >> version [
	^ 'HPKE-v1' asByteArray
]

{ #category : #private }
GtsV2HpkeBase class >> labeledExtractSalt: salt label: label input: input [
	^ GtsV2SealedHash hkdfExtractSalt: salt input: self version, self suiteIdentifier, label asByteArray, input
]

{ #category : #private }
GtsV2HpkeBase class >> labeledExpand: pseudoRandomKey label: label info: info length: length [
	^ GtsV2SealedHash hkdfExpand: pseudoRandomKey
		info: (ByteArray with: length // 256 with: length \\ 256), self version, self suiteIdentifier, label asByteArray, info
		length: length
]

{ #category : #keys }
GtsV2HpkeBase class >> keyAndNonceFor: sharedSecret info: info [
	"RFC 9180 section 5.1 in base mode: key, base_nonce."
	| pskIdHash infoHash context secret |
	pskIdHash := self labeledExtractSalt: #[] label: 'psk_id_hash' input: #[].
	infoHash := self labeledExtractSalt: #[] label: 'info_hash' input: info.
	context := #[0], pskIdHash, infoHash.
	secret := self labeledExtractSalt: sharedSecret label: 'secret' input: #[].
	^ {
		self labeledExpand: secret label: 'key' info: context length: 32.
		self labeledExpand: secret label: 'base_nonce' info: context length: 12 }
]

{ #category : #opening }
GtsV2HpkeBase class >> openEncapsulation: encapsulation ciphertext: ciphertext seed: seed info: info [
	"OpenBase of RFC 9180 section 6.1 with the X-Wing KEM, an empty aad and sequence number zero; nil when the AEAD refuses."
	| sharedSecret schedule |
	sharedSecret := GtsV2XWing decapsulate: encapsulation seed: seed.
	schedule := self keyAndNonceFor: sharedSecret info: info.
	^ GtsV2AesGcm decrypt: ciphertext key: schedule first nonce: schedule second additionalData: #[]
]

{ #category : #wrapping }
GtsV2HpkeBase class >> wrap: segmentKey to: recipientPublicKey info: info seed: ephemeralSeed [
	"SealBase of RFC 9180 section 6.1 with the X-Wing KEM, an empty aad and sequence number zero, of the 32-byte segment key for one recipient (P8 9.2). The public key MUST be 1,216 bytes (P8-60); another length signals GtsV2SealedWrapRefused and writes nothing. Answers { encapsulation (1,120 bytes). wrapped (48 bytes) }."
	| encapsulated schedule |
	recipientPublicKey size = 1216 ifFalse: [
		GtsV2SealedWrapRefused signal: 'a recipient public key is 1,216 bytes (P8-60), not ', recipientPublicKey size printString ].
	encapsulated := GtsV2XWing encapsulateTo: recipientPublicKey seed: ephemeralSeed.
	schedule := self keyAndNonceFor: encapsulated second info: info.
	^ {
		encapsulated first.
		GtsV2AesGcm encrypt: segmentKey key: schedule first nonce: schedule second additionalData: #[] }
]
