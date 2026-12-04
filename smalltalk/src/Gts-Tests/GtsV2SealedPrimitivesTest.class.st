"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedPrimitivesTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #private }
GtsV2SealedPrimitivesTest >> vector: name [
	^ STONJSON fromString: ('/workspace/vectors/v2/P8/', name, '.json') asFileReference contents
]

{ #category : #tests }
GtsV2SealedPrimitivesTest >> testAes256GcmSivKnownAnswers [
	"RFC 8452 Appendix C.2 as P8 p8-aead-kat records it: encryption reproduces each result, decryption returns the plaintext and a changed tag is refused."
	((self vector: 'p8-aead-kat') at: 'cases') do: [ :case |
		| key nonce aad plain result sealed tampered |
		key := GtsHex decode: (case at: 'key').
		nonce := GtsHex decode: (case at: 'nonce').
		aad := GtsHex decode: (case at: 'aad').
		plain := GtsHex decode: (case at: 'plaintext').
		result := GtsHex decode: (case at: 'result').
		sealed := GtsV2AesGcmSiv encrypt: plain key: key nonce: nonce additionalData: aad.
		self assert: sealed equals: result.
		self assert: (GtsV2AesGcmSiv decrypt: result key: key nonce: nonce additionalData: aad) equals: plain.
		tampered := result copy.
		tampered at: tampered size put: ((tampered at: tampered size) bitXor: 1).
		self assert: (GtsV2AesGcmSiv decrypt: tampered key: key nonce: nonce additionalData: aad) isNil ]
]

{ #category : #tests }
GtsV2SealedPrimitivesTest >> testHmacSha256KnownAnswer [
	((self vector: 'p8-hmac-kat') at: 'cases') do: [ :case |
		self
			assert: (GtsHex encode: (GtsV2SealedHash hmacSha256Key: (GtsHex decode: (case at: 'key')) message: (GtsHex decode: (case at: 'message'))))
			equals: (case at: 'hmac_sha256') ]
]

{ #category : #tests }
GtsV2SealedPrimitivesTest >> testKeyScheduleAndHkdfKnownAnswers [
	"P8 5 for the segment key 00..1f, and RFC 5869 Appendix A cases 1 and 3."
	((self vector: 'p8-key-schedule') at: 'cases') do: [ :case |
		| prk |
		(case includesKey: 'k_aead')
			ifTrue: [
				prk := GtsV2SealedHash hkdfExtractSalt: (GtsHex decode: (case at: 'salt')) input: (GtsHex decode: (case at: 'segment_key')).
				self assert: (GtsHex encode: prk) equals: (case at: 'prk').
				self assert: (GtsHex encode: (GtsV2SealedHash hkdfExpand: prk info: (GtsHex decode: (case at: 'info_aead')) length: 32)) equals: (case at: 'k_aead').
				self assert: (GtsHex encode: (GtsV2SealedHash hkdfExpand: prk info: (GtsHex decode: (case at: 'info_commit')) length: 32)) equals: (case at: 'k_commit') ]
			ifFalse: [
				prk := GtsV2SealedHash hkdfExtractSalt: (GtsHex decode: (case at: 'salt')) input: (GtsHex decode: (case at: 'ikm')).
				self assert: (GtsHex encode: prk) equals: (case at: 'prk').
				self assert: (GtsHex encode: (GtsV2SealedHash hkdfExpand: prk info: (GtsHex decode: (case at: 'info')) length: (case at: 'length'))) equals: (case at: 'okm') ] ]
]

{ #category : #tests }
GtsV2SealedPrimitivesTest >> testXWingKnownAnswer [
	"The first vector of Appendix C of draft-connolly-cfrg-xwing-kem-11: the public key of the seed and the decapsulation of the ciphertext."
	| case publicKey |
	case := ((self vector: 'xwing-kat') at: 'cases') first.
	publicKey := GtsV2XWing publicKeyOf: (GtsHex decode: (case at: 'seed')).
	self assert: (GtsHex encode: publicKey) equals: (case at: 'pk').
	self
		assert: (GtsHex encode: (GtsV2XWing decapsulate: (GtsHex decode: (case at: 'ct')) seed: (GtsHex decode: (case at: 'seed'))))
		equals: (case at: 'ss').
	self
		assert: (GtsHex encode: (GtsBlake3 deriveWith: 'gts2 recipient key id' bytes: (GtsCborWriter encode: { 1. publicKey })))
		equals: (case at: 'recipient_key_id')
]

{ #category : #tests }
GtsV2SealedPrimitivesTest >> testHpkeWrapKnownAnswer [
	"P8 9.2: the key schedule values and the unwrapped segment key of p8-wrap-kat."
	| result seed schedule |
	result := ((self vector: 'p8-wrap-kat') at: 'cases') first at: 'result'.
	seed := (1 to: 32) asArray collect: [ :i | i - 1 ].
	seed := seed asByteArray.
	self assert: (GtsHex encode: (GtsV2XWing publicKeyOf: seed)) equals: (result at: 'pk').
	schedule := GtsV2HpkeBase
		keyAndNonceFor: (GtsV2XWing decapsulate: (GtsHex decode: (result at: 'encapsulation')) seed: seed)
		info: (GtsHex decode: (result at: 'info')).
	self assert: (GtsHex encode: schedule first) equals: (result at: 'key').
	self assert: (GtsHex encode: schedule second) equals: (result at: 'base_nonce').
	self
		assert: (GtsHex encode: (GtsV2HpkeBase
			openEncapsulation: (GtsHex decode: (result at: 'encapsulation'))
			ciphertext: (GtsHex decode: (result at: 'wrapped'))
			seed: seed
			info: (GtsHex decode: (result at: 'info'))))
		equals: (result at: 'unwrapped_sk')
]

{ #category : #tests }
GtsV2SealedPrimitivesTest >> testWrapEncapsulationKnownAnswer [
	"P8 9.2: with the encapsulation seed 80 81 .. bf the wrap of the segment key 00 01 .. 1f to the recipient key of p8-wrap-kat writes its recorded encapsulation and wrapped key."
	| result wrapped |
	result := ((self vector: 'p8-wrap-kat') at: 'cases') first at: 'result'.
	wrapped := GtsV2HpkeBase
		wrap: ((0 to: 31) asArray asByteArray)
		to: (GtsHex decode: (result at: 'pk'))
		info: (GtsHex decode: (result at: 'info'))
		seed: ((128 to: 191) asArray asByteArray).
	self assert: (GtsHex encode: wrapped first) equals: (result at: 'encapsulation').
	self assert: (GtsHex encode: wrapped second) equals: (result at: 'wrapped')
]

{ #category : #tests }
GtsV2SealedPrimitivesTest >> testWrapRefusesRecipientKeysOfOtherLengths [
	"P8-60 (p8-wrap-pk-length): a recipient public key of 1215 or 1217 bytes is an error of the wrap call and no entry is written."
	((self vector: 'p8-wrap-pk-length') at: 'cases') do: [ :case | | length |
		length := (case at: 'writer_request') at: 'recipient_public_key_length'.
		self
			should: [ GtsV2HpkeBase wrap: (ByteArray new: 32) to: (ByteArray new: length) info: #[] seed: (ByteArray new: 64) ]
			raise: GtsV2SealedWrapRefused ]
]
