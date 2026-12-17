"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateHeldKey,
	#superclass : #Object,
	#instVars : [ 'keyId', 'algorithm', 'publicKey' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateHeldKey class >> keyId: keyId algorithm: algorithm publicKey: publicKey [
	"A P6 public key held under the identifier keyId, 32 bytes. Signals GtsV2StateInvalid for another identifier size or a key that is not a ByteArray."
	GtsV2StateRecord require: (publicKey isKindOf: ByteArray).
	^ self new
		setKeyId: (GtsV2StateRecord octets: keyId)
		algorithm: (GtsV2StateRecord number: algorithm)
		publicKey: publicKey
]

{ #category : #'instance creation' }
GtsV2StateHeldKey class >> algorithm: algorithm publicKey: publicKey [
	"The key held under its own identifier, the hash of [algorithm, public key] (P6 section 3.2)."
	^ self keyId: (self identifierOf: algorithm publicKey: publicKey) algorithm: algorithm publicKey: publicKey
]

{ #category : #constants }
GtsV2StateHeldKey class >> identifierOf: algorithm publicKey: publicKey [
	^ GtsBlake3 deriveWith: 'gts2 key id' bytes: (GtsCborWriter encode: { algorithm. publicKey })
]

{ #category : #initialization }
GtsV2StateHeldKey >> setKeyId: id algorithm: code publicKey: key [
	keyId := id.
	algorithm := code.
	publicKey := key
]

{ #category : #accessing }
GtsV2StateHeldKey >> keyId [
	"The identifier the caller files the key under."
	^ keyId
]

{ #category : #accessing }
GtsV2StateHeldKey >> algorithm [
	"The registry code of the signature algorithm of the key."
	^ algorithm
]

{ #category : #accessing }
GtsV2StateHeldKey >> publicKey [
	^ publicKey
]

{ #category : #accessing }
GtsV2StateHeldKey >> entry [
	"The key as the entry { key identifier. algorithm. public key } that GtsV2ContentRead takes."
	^ { keyId. algorithm. publicKey }
]

{ #category : #comparing }
GtsV2StateHeldKey >> = other [
	^ (other isKindOf: GtsV2StateHeldKey)
		and: [ keyId = other keyId and: [ algorithm = other algorithm and: [ publicKey = other publicKey ] ] ]
]

{ #category : #comparing }
GtsV2StateHeldKey >> hash [
	^ keyId hash bitXor: algorithm hash
]
