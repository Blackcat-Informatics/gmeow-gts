"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedHash,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #digests }
GtsV2SealedHash class >> digestNamed: name of: aByteArray [
	| input output length |
	input := aByteArray asByteArray.
	input ifEmpty: [ input := ByteArray new: 1. ^ self digestNamed: name emptyInput: input ].
	output := ByteArray new: 64.
	length := ByteArray new: 8.
	GtsV2SealedLibcrypto uniqueInstance
		digestNamed: name asByteArray, #[0]
		data: input
		length: aByteArray size
		output: output
		outputLength: length.
	^ output copyFrom: 1 to: (length unsignedLongLongAt: 1)
]

{ #category : #digests }
GtsV2SealedHash class >> digestNamed: name emptyInput: scratch [
	| output length |
	output := ByteArray new: 64.
	length := ByteArray new: 8.
	GtsV2SealedLibcrypto uniqueInstance
		digestNamed: name asByteArray, #[0]
		data: scratch
		length: 0
		output: output
		outputLength: length.
	^ output copyFrom: 1 to: (length unsignedLongLongAt: 1)
]

{ #category : #digests }
GtsV2SealedHash class >> sha256: aByteArray [
	^ self digestNamed: 'SHA256' of: aByteArray
]

{ #category : #digests }
GtsV2SealedHash class >> sha3256: aByteArray [
	^ self digestNamed: 'SHA3-256' of: aByteArray
]

{ #category : #digests }
GtsV2SealedHash class >> shake256: aByteArray length: length [
	| library digest context input output |
	library := GtsV2SealedLibcrypto uniqueInstance.
	input := aByteArray size = 0 ifTrue: [ ByteArray new: 1 ] ifFalse: [ aByteArray asByteArray ].
	output := ByteArray new: length.
	digest := library fetchDigest: 'SHAKE-256' asByteArray, #[0].
	context := library newDigestContext.
	[ (library digestInit: context digest: digest) = 1
		ifFalse: [ GtsCryptoError signal: 'SHAKE-256 initialization failed' ].
	(library digestUpdate: context data: input length: aByteArray size) = 1
		ifFalse: [ GtsCryptoError signal: 'SHAKE-256 update failed' ].
	(library digestFinalXof: context output: output length: length) = 1
		ifFalse: [ GtsCryptoError signal: 'SHAKE-256 output failed' ] ]
		ensure: [ library freeDigestContext: context. library freeDigest: digest ].
	^ output
]

{ #category : #authentication }
GtsV2SealedHash class >> hmacSha256Key: key message: message [
	"RFC 2104 with SHA-256 (block 64 bytes); an empty key is the zero key."
	| block inner outer |
	block := key size > 64 ifTrue: [ self sha256: key ] ifFalse: [ key asByteArray ].
	block := block, (ByteArray new: 64 - block size).
	inner := self sha256: (block collect: [ :byte | byte bitXor: 16r36 ]), message asByteArray.
	outer := self sha256: (block collect: [ :byte | byte bitXor: 16r5C ]), inner.
	^ outer
]

{ #category : #derivation }
GtsV2SealedHash class >> hkdfExtractSalt: salt input: input [
	"RFC 5869 section 2.2: an absent salt is HashLen zero bytes, which HMAC treats as the empty key."
	^ self hmacSha256Key: salt message: input
]

{ #category : #derivation }
GtsV2SealedHash class >> hkdfExpand: pseudoRandomKey info: info length: length [
	"RFC 5869 section 2.3."
	| output previous counter |
	output := WriteStream on: ByteArray new.
	previous := #[].
	counter := 1.
	[ output position < length ] whileTrue: [
		previous := self hmacSha256Key: pseudoRandomKey message: previous, info asByteArray, (ByteArray with: counter).
		output nextPutAll: previous.
		counter := counter + 1 ].
	^ output contents copyFrom: 1 to: length
]
