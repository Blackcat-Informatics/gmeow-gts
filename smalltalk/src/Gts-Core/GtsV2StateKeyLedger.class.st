"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateKeyLedger,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #accounting }
GtsV2StateKeyLedger >> reserveEncryptions: count [
	"Atomically reserve count encryptions of the secret in nonrollbackable host storage. Reservations survive failure. Signal GtsV2StateCapacity for an unknown, exhausted or unavailable counter, before the key is used."
	^ self subclassResponsibility
]

{ #category : #accounting }
GtsV2StateKeyLedger >> reserveFailedOpen [
	"Reserve one failed opening before the secret is used to open. Signal GtsV2StateCapacity for an unknown, exhausted or unavailable counter."
	^ self subclassResponsibility
]

{ #category : #accounting }
GtsV2StateKeyLedger >> releaseSuccessfulOpen [
	"Release the reservation of an opening that succeeded; a successful open releases only its own reservation."
	^ self subclassResponsibility
]
