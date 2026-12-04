"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2AesGcm,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #private }
GtsV2AesGcm class >> multiply: x by: h [
	"NIST SP 800-38D algorithm 1 on 128-bit big-endian integers."
	| z v |
	z := 0.
	v := h.
	127 to: 0 by: -1 do: [ :bit |
		(x bitAt: bit + 1) = 1 ifTrue: [ z := z bitXor: v ].
		v := (v bitAnd: 1) = 1
			ifTrue: [ (v bitShift: -1) bitXor: (16rE1 bitShift: 120) ]
			ifFalse: [ v bitShift: -1 ] ].
	^ z
]

{ #category : #private }
GtsV2AesGcm class >> integerOf: bytes [
	^ bytes inject: 0 into: [ :value :byte | (value bitShift: 8) + byte ]
]

{ #category : #private }
GtsV2AesGcm class >> bytesOf: value size: size [
	| out |
	out := ByteArray new: size.
	1 to: size do: [ :index | out at: index put: ((value bitShift: (size - index) * -8) bitAnd: 16rFF) ].
	^ out
]

{ #category : #private }
GtsV2AesGcm class >> ghashKey: h additionalData: additionalData ciphertext: ciphertext [
	| y data |
	y := 0.
	data := WriteStream on: ByteArray new.
	data nextPutAll: additionalData.
	additionalData size \\ 16 = 0 ifFalse: [ data nextPutAll: (ByteArray new: 16 - (additionalData size \\ 16)) ].
	data nextPutAll: ciphertext.
	ciphertext size \\ 16 = 0 ifFalse: [ data nextPutAll: (ByteArray new: 16 - (ciphertext size \\ 16)) ].
	data nextPutAll: (self bytesOf: additionalData size * 8 size: 8).
	data nextPutAll: (self bytesOf: ciphertext size * 8 size: 8).
	data := data contents.
	1 to: data size by: 16 do: [ :index |
		y := self multiply: (y bitXor: (self integerOf: (data copyFrom: index to: index + 15))) by: h ].
	^ y
]

{ #category : #private }
GtsV2AesGcm class >> keystreamXor: data cipher: cipher nonce: nonce [
	"CTR from inc32(J0) with a 12-byte nonce: J0 = nonce || 0^31 || 1."
	| counter output block |
	output := ByteArray new: data size.
	counter := 2.
	1 to: data size by: 16 do: [ :index |
		block := cipher encryptBlock: nonce, (self bytesOf: counter size: 4).
		index to: (index + 15 min: data size) do: [ :at |
			output at: at put: ((data at: at) bitXor: (block at: at - index + 1)) ].
		counter := (counter + 1) bitAnd: 16rFFFFFFFF ].
	^ output
]

{ #category : #private }
GtsV2AesGcm class >> tagFor: ciphertext key: key nonce: nonce additionalData: additionalData [
	| cipher h s j0 |
	cipher := GtsV2Aes256 key: key.
	h := self integerOf: (cipher encryptBlock: (ByteArray new: 16)).
	s := self ghashKey: h additionalData: additionalData asByteArray ciphertext: ciphertext.
	j0 := cipher encryptBlock: nonce asByteArray, #[0 0 0 1].
	^ self bytesOf: (s bitXor: (self integerOf: j0)) size: 16
]

{ #category : #sealing }
GtsV2AesGcm class >> encrypt: plaintext key: key nonce: nonce additionalData: additionalData [
	"NIST SP 800-38D with a 96-bit nonce and a 128-bit tag, as RFC 9180 fixes AES-256-GCM."
	| ciphertext |
	nonce size = 12 ifFalse: [ GtsCryptoError signal: 'an AES-GCM nonce is 12 bytes' ].
	ciphertext := self keystreamXor: plaintext asByteArray cipher: (GtsV2Aes256 key: key) nonce: nonce asByteArray.
	^ ciphertext, (self tagFor: ciphertext key: key nonce: nonce additionalData: additionalData)
]

{ #category : #sealing }
GtsV2AesGcm class >> decrypt: sealed key: key nonce: nonce additionalData: additionalData [
	"The plaintext, or nil when the tag does not verify."
	| ciphertext tag expected difference |
	sealed size < 16 ifTrue: [ ^ nil ].
	ciphertext := sealed copyFrom: 1 to: sealed size - 16.
	tag := sealed copyFrom: sealed size - 15 to: sealed size.
	expected := self tagFor: ciphertext key: key nonce: nonce additionalData: additionalData.
	difference := 0.
	1 to: 16 do: [ :index | difference := difference bitOr: ((expected at: index) bitXor: (tag at: index)) ].
	difference = 0 ifFalse: [ ^ nil ].
	^ self keystreamXor: ciphertext cipher: (GtsV2Aes256 key: key) nonce: nonce asByteArray
]
