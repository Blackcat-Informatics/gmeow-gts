"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2AesGcmSiv,
	#superclass : #Object,
	#instVars : [ 'authenticationKey', 'encryptionCipher' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2AesGcmSiv class >> key: key nonce: nonce [
	"RFC 8452 section 4: derive the per-nonce keys of AEAD_AES_256_GCM_SIV."
	| generator authentication encryption |
	key size = 32 ifFalse: [ GtsCryptoError signal: 'an AES-256-GCM-SIV key is 32 bytes' ].
	nonce size = 12 ifFalse: [ GtsCryptoError signal: 'an AES-GCM-SIV nonce is 12 bytes' ].
	generator := GtsV2Aes256 key: key.
	authentication := ByteArray new: 16.
	encryption := ByteArray new: 32.
	0 to: 5 do: [ :counter |
		| block half |
		block := (ByteArray with: counter with: 0 with: 0 with: 0), nonce asByteArray.
		half := (generator encryptBlock: block) copyFrom: 1 to: 8.
		counter < 2
			ifTrue: [ authentication replaceFrom: counter * 8 + 1 to: counter * 8 + 8 with: half startingAt: 1 ]
			ifFalse: [ encryption replaceFrom: (counter - 2) * 8 + 1 to: (counter - 2) * 8 + 8 with: half startingAt: 1 ] ].
	^ self new initializeAuthenticationKey: authentication encryptionKey: encryption
]

{ #category : #sealing }
GtsV2AesGcmSiv class >> encrypt: plaintext key: key nonce: nonce additionalData: additionalData [
	^ (self key: key nonce: nonce) encrypt: plaintext nonce: nonce additionalData: additionalData
]

{ #category : #sealing }
GtsV2AesGcmSiv class >> decrypt: ciphertext key: key nonce: nonce additionalData: additionalData [
	"The plaintext, or nil when the cipher refuses (the tag does not verify)."
	^ (self key: key nonce: nonce) decrypt: ciphertext nonce: nonce additionalData: additionalData
]

{ #category : #initialization }
GtsV2AesGcmSiv >> initializeAuthenticationKey: authentication encryptionKey: encryption [
	authenticationKey := authentication.
	encryptionCipher := GtsV2Aes256 key: encryption.
	^ self
]

{ #category : #private }
GtsV2AesGcmSiv >> padded: data [
	| remainder |
	remainder := data size \\ 16.
	^ remainder = 0 ifTrue: [ data asByteArray ] ifFalse: [ data asByteArray, (ByteArray new: 16 - remainder) ]
]

{ #category : #private }
GtsV2AesGcmSiv >> tagFor: plaintext nonce: nonce additionalData: additionalData [
	| polyval lengths block |
	polyval := GtsV2Polyval key: authenticationKey.
	block := self padded: additionalData.
	1 to: block size by: 16 do: [ :index | polyval addBlock: (block copyFrom: index to: index + 15) ].
	block := self padded: plaintext.
	1 to: block size by: 16 do: [ :index | polyval addBlock: (block copyFrom: index to: index + 15) ].
	lengths := ByteArray new: 16.
	1 to: 8 do: [ :index |
		lengths at: index put: ((additionalData size * 8 bitShift: (index - 1) * -8) bitAnd: 16rFF).
		lengths at: index + 8 put: ((plaintext size * 8 bitShift: (index - 1) * -8) bitAnd: 16rFF) ].
	polyval addBlock: lengths.
	block := polyval digest.
	1 to: 12 do: [ :index | block at: index put: ((block at: index) bitXor: (nonce at: index)) ].
	block at: 16 put: ((block at: 16) bitAnd: 16r7F).
	^ encryptionCipher encryptBlock: block
]

{ #category : #private }
GtsV2AesGcmSiv >> keystreamXor: data tag: tag [
	"CTR mode of RFC 8452 section 4: the first four bytes of the counter block are a little-endian counter."
	| counterBlock counter output block |
	counterBlock := tag copy.
	counterBlock at: 16 put: ((counterBlock at: 16) bitOr: 16r80).
	counter := (counterBlock at: 1) + ((counterBlock at: 2) bitShift: 8) + ((counterBlock at: 3) bitShift: 16) + ((counterBlock at: 4) bitShift: 24).
	output := ByteArray new: data size.
	1 to: data size by: 16 do: [ :index |
		1 to: 4 do: [ :offset | counterBlock at: offset put: ((counter bitShift: (offset - 1) * -8) bitAnd: 16rFF) ].
		block := encryptionCipher encryptBlock: counterBlock.
		index to: (index + 15 min: data size) do: [ :at |
			output at: at put: ((data at: at) bitXor: (block at: at - index + 1)) ].
		counter := (counter + 1) bitAnd: 16rFFFFFFFF ].
	^ output
]

{ #category : #sealing }
GtsV2AesGcmSiv >> encrypt: plaintext nonce: nonce additionalData: additionalData [
	| tag |
	tag := self tagFor: plaintext nonce: nonce additionalData: additionalData.
	^ (self keystreamXor: plaintext asByteArray tag: tag), tag
]

{ #category : #sealing }
GtsV2AesGcmSiv >> decrypt: ciphertext nonce: nonce additionalData: additionalData [
	| tag plaintext expected difference |
	ciphertext size < 16 ifTrue: [ ^ nil ].
	tag := ciphertext copyFrom: ciphertext size - 15 to: ciphertext size.
	plaintext := self keystreamXor: (ciphertext copyFrom: 1 to: ciphertext size - 16) tag: tag.
	expected := self tagFor: plaintext nonce: nonce additionalData: additionalData.
	difference := 0.
	1 to: 16 do: [ :index | difference := difference bitOr: ((expected at: index) bitXor: (tag at: index)) ].
	^ difference = 0 ifTrue: [ plaintext ]
]
