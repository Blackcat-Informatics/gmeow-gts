"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateProtection,
	#superclass : #Object,
	#instVars : [ 'keyId', 'secret', 'ledger' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateProtection class >> keyId: keyId secret: secret ledger: ledger [
	"A page secret of 32 bytes, its 32-byte identifier and the GtsV2StateKeyLedger that accounts for its use. Signals GtsV2StateInvalid for another size."
	^ self new
		setKeyId: (GtsV2StateRecord octets: keyId)
		secret: (GtsV2StateRecord octets: secret)
		ledger: ledger
]

{ #category : #initialization }
GtsV2StateProtection >> setKeyId: id secret: bytes ledger: aLedger [
	keyId := id.
	secret := bytes.
	ledger := aLedger
]

{ #category : #accessing }
GtsV2StateProtection >> keyId [
	^ keyId
]

{ #category : #accessing }
GtsV2StateProtection >> secret [
	^ secret
]

{ #category : #accessing }
GtsV2StateProtection >> ledger [
	^ ledger
]

{ #category : #copying }
GtsV2StateProtection >> withLedger: anotherLedger [
	"The protection of the same secret under another ledger."
	^ self class new setKeyId: keyId secret: secret ledger: anotherLedger
]

{ #category : #printing }
GtsV2StateProtection >> printOn: stream [
	"Never print the secret."
	stream nextPutAll: 'a GtsV2StateProtection'
]
