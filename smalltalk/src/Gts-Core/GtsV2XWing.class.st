"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2XWing,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2XWing class >> label [
	"The X-Wing label of draft-connolly-cfrg-xwing-kem-11: the six bytes of the ASCII art \\./ /^\\."
	^ #[16r5C 16r2E 16r2F 16r2F 16r5E 16r5C]
]

{ #category : #expanding }
GtsV2XWing class >> expandSeed: seed [
	"The 96 bytes SHAKE256(seed): d, z of ML-KEM-768 and the X25519 secret key."
	seed size = 32 ifFalse: [ GtsCryptoError signal: 'an X-Wing seed is 32 bytes' ].
	^ GtsV2SealedHash shake256: seed length: 96
]

{ #category : #x25519 }
GtsV2XWing class >> x25519: scalar point: point [
	| output library |
	library := GtsV2SealedSodium uniqueInstance.
	library initializeSodium.
	output := ByteArray new: 32.
	library scalarMultiply: scalar asByteArray point: point asByteArray output: output.
	^ output
]

{ #category : #x25519 }
GtsV2XWing class >> x25519Base: scalar [
	| output library |
	library := GtsV2SealedSodium uniqueInstance.
	library initializeSodium.
	output := ByteArray new: 32.
	library scalarMultiplyBase: scalar asByteArray output: output.
	^ output
]

{ #category : #mlkem }
GtsV2XWing class >> mlkemKeyFromSeed: seed [
	"An ML-KEM-768 EVP_PKEY from its 64-byte seed d || z (FIPS 203 section 6.1), through OpenSSL 3.5; the caller frees it."
	| library context builder parameters keyOut key |
	library := GtsV2SealedLibcrypto uniqueInstance.
	context := library newKeyContextNamed: 'ML-KEM-768' asByteArray, #[0].
	context isNull ifTrue: [ GtsCryptoError signal: 'OpenSSL has no ML-KEM-768' ].
	builder := library newParameterBuilder.
	keyOut := ByteArray new: 8.
	[ (library builder: builder pushOctets: 'seed' asByteArray, #[0] data: seed asByteArray length: 64) = 1
		ifFalse: [ GtsCryptoError signal: 'OpenSSL refused the ML-KEM seed parameter' ].
	parameters := library builderParameters: builder.
	(library fromDataInit: context) = 1 ifFalse: [ GtsCryptoError signal: 'OpenSSL refused ML-KEM key import' ].
	(library fromData: context key: keyOut selection: 16r87 parameters: parameters) = 1
		ifFalse: [ GtsCryptoError signal: 'OpenSSL refused the ML-KEM seed' ].
	key := ExternalAddress fromAddress: (keyOut unsignedLongLongAt: 1) ]
		ensure: [
			parameters ifNotNil: [ library freeParameters: parameters ].
			library freeParameterBuilder: builder.
			library freeKeyContext: context ].
	^ key
]

{ #category : #mlkem }
GtsV2XWing class >> mlkemPublicKeyOf: seed64 [
	"The 1,184-byte ML-KEM-768 encapsulation key of the seed."
	| library key buffer length |
	library := GtsV2SealedLibcrypto uniqueInstance.
	key := self mlkemKeyFromSeed: seed64.
	buffer := ByteArray new: 1184.
	length := ByteArray new: 8.
	[ (library key: key octetParameter: 'pub' asByteArray, #[0] into: buffer size: 1184 length: length) = 1
		ifFalse: [ GtsCryptoError signal: 'OpenSSL gave no ML-KEM public key' ] ]
		ensure: [ library freeKey: key ].
	^ buffer
]

{ #category : #mlkem }
GtsV2XWing class >> mlkemDecapsulate: ciphertext seed: seed64 [
	"The 32-byte ML-KEM-768 shared secret; ML-KEM never fails on a well-sized ciphertext (implicit rejection)."
	| library key context secret length |
	library := GtsV2SealedLibcrypto uniqueInstance.
	key := self mlkemKeyFromSeed: seed64.
	context := library newKeyContextFrom: key.
	secret := ByteArray new: 32.
	length := ByteArray new: 8.
	length unsignedLongLongAt: 1 put: 32.
	[ (library decapsulateInit: context) = 1 ifFalse: [ GtsCryptoError signal: 'OpenSSL refused ML-KEM decapsulation' ].
	(library decapsulate: context secret: secret secretLength: length wrapped: ciphertext asByteArray wrappedLength: ciphertext size) = 1
		ifFalse: [ GtsCryptoError signal: 'OpenSSL ML-KEM decapsulation failed' ] ]
		ensure: [ library freeKeyContext: context. library freeKey: key ].
	^ secret
]

{ #category : #keys }
GtsV2XWing class >> publicKeyOf: seed [
	"The 1,216-byte encapsulation key: the ML-KEM-768 key then the X25519 public key."
	| expanded |
	expanded := self expandSeed: seed.
	^ (self mlkemPublicKeyOf: (expanded copyFrom: 1 to: 64)), (self x25519Base: (expanded copyFrom: 65 to: 96))
]

{ #category : #keys }
GtsV2XWing class >> decapsulate: ciphertext seed: seed [
	"The 32-byte shared secret of the 1,120-byte ciphertext: SHA3-256(ss_M || ss_X || ct_X || pk_X || label)."
	| expanded secretM secretX ciphertextX publicX |
	ciphertext size = 1120 ifFalse: [ GtsCryptoError signal: 'an X-Wing ciphertext is 1,120 bytes' ].
	expanded := self expandSeed: seed.
	ciphertextX := ciphertext copyFrom: 1089 to: 1120.
	secretM := self mlkemDecapsulate: (ciphertext copyFrom: 1 to: 1088) seed: (expanded copyFrom: 1 to: 64).
	secretX := self x25519: (expanded copyFrom: 65 to: 96) point: ciphertextX.
	publicX := self x25519Base: (expanded copyFrom: 65 to: 96).
	^ GtsV2SealedHash sha3256: secretM, secretX, ciphertextX, publicX, self label
]

{ #category : #mlkem }
GtsV2XWing class >> mlkemKeyFromPublic: publicKey [
	"An ML-KEM-768 EVP_PKEY from its 1,184-byte encapsulation key; the caller frees it."
	| library context builder parameters keyOut key |
	library := GtsV2SealedLibcrypto uniqueInstance.
	context := library newKeyContextNamed: 'ML-KEM-768' asByteArray, #[0].
	context isNull ifTrue: [ GtsCryptoError signal: 'OpenSSL has no ML-KEM-768' ].
	builder := library newParameterBuilder.
	keyOut := ByteArray new: 8.
	[ (library builder: builder pushOctets: 'pub' asByteArray, #[0] data: publicKey asByteArray length: 1184) = 1
		ifFalse: [ GtsCryptoError signal: 'OpenSSL refused the ML-KEM public key parameter' ].
	parameters := library builderParameters: builder.
	(library fromDataInit: context) = 1 ifFalse: [ GtsCryptoError signal: 'OpenSSL refused ML-KEM key import' ].
	(library fromData: context key: keyOut selection: 16r86 parameters: parameters) = 1
		ifFalse: [ GtsCryptoError signal: 'OpenSSL refused the ML-KEM public key' ].
	key := ExternalAddress fromAddress: (keyOut unsignedLongLongAt: 1) ]
		ensure: [
			parameters ifNotNil: [ library freeParameters: parameters ].
			library freeParameterBuilder: builder.
			library freeKeyContext: context ].
	^ key
]

{ #category : #mlkem }
GtsV2XWing class >> mlkemEncapsulate: publicKey coins: coins [
	"The 1,088-byte ciphertext and the 32-byte shared secret of ML-KEM-768 encapsulation with the 32 bytes of randomness given, as { ciphertext. secret }."
	| library key context builder parameters ciphertext secret ciphertextLength secretLength |
	library := GtsV2SealedLibcrypto uniqueInstance.
	key := self mlkemKeyFromPublic: publicKey.
	context := library newKeyContextFrom: key.
	builder := library newParameterBuilder.
	ciphertext := ByteArray new: 1088.
	secret := ByteArray new: 32.
	ciphertextLength := ByteArray new: 8.
	ciphertextLength unsignedLongLongAt: 1 put: 1088.
	secretLength := ByteArray new: 8.
	secretLength unsignedLongLongAt: 1 put: 32.
	[ (library builder: builder pushOctets: 'ikme' asByteArray, #[0] data: coins asByteArray length: 32) = 1
		ifFalse: [ GtsCryptoError signal: 'OpenSSL refused the ML-KEM randomness parameter' ].
	parameters := library builderParameters: builder.
	(library encapsulateInit: context parameters: parameters) = 1
		ifFalse: [ GtsCryptoError signal: 'OpenSSL refused ML-KEM encapsulation' ].
	(library encapsulate: context wrapped: ciphertext wrappedLength: ciphertextLength secret: secret secretLength: secretLength) = 1
		ifFalse: [ GtsCryptoError signal: 'OpenSSL ML-KEM encapsulation failed' ] ]
		ensure: [
			parameters ifNotNil: [ library freeParameters: parameters ].
			library freeParameterBuilder: builder.
			library freeKeyContext: context.
			library freeKey: key ].
	^ { ciphertext. secret }
]

{ #category : #keys }
GtsV2XWing class >> encapsulateTo: publicKey seed: ephemeralSeed [
	"EncapsulateDerand of draft-connolly-cfrg-xwing-kem-11: the 64 bytes ephemeralSeed give the ML-KEM randomness (the first 32) and the ephemeral X25519 key (the last 32). Answers { ciphertext (1,120 bytes). shared secret (32 bytes) }."
	| keyM publicX ephemeral encapsulated ciphertextX secretX |
	(publicKey size = 1216 and: [ ephemeralSeed size = 64 ]) ifFalse: [ GtsCryptoError signal: 'an X-Wing public key is 1,216 bytes and its encapsulation seed 64' ].
	keyM := publicKey copyFrom: 1 to: 1184.
	publicX := publicKey copyFrom: 1185 to: 1216.
	ephemeral := ephemeralSeed copyFrom: 33 to: 64.
	encapsulated := self mlkemEncapsulate: keyM coins: (ephemeralSeed copyFrom: 1 to: 32).
	ciphertextX := self x25519Base: ephemeral.
	secretX := self x25519: ephemeral point: publicX.
	^ {
		encapsulated first, ciphertextX.
		GtsV2SealedHash sha3256: encapsulated second, secretX, ciphertextX, publicX, self label }
]
