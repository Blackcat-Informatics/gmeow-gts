"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateCountingLedger,
	#superclass : #GtsV2StateKeyLedger,
	#instVars : [ 'encryptions', 'failedOpens', 'released', 'exhausted', 'encryptionLimit' ],
	#category : #'Gts-Tests'
}

{ #category : #initialization }
GtsV2StateCountingLedger >> initialize [
	super initialize.
	encryptions := 0.
	failedOpens := 0.
	released := 0.
	exhausted := false
]

{ #category : #accessing }
GtsV2StateCountingLedger >> encryptions [
	"The encryptions reserved so far."
	^ encryptions
]

{ #category : #accessing }
GtsV2StateCountingLedger >> exhaust [
	exhausted := true
]

{ #category : #accessing }
GtsV2StateCountingLedger >> allowEncryptions: count [
	"Refuse the reservation that would take more than count encryptions from now on."
	encryptionLimit := encryptions + count
]

{ #category : #accessing }
GtsV2StateCountingLedger >> failedOpens [
	"The failed-open reservations taken so far, whether or not they were released."
	^ failedOpens
]

{ #category : #accessing }
GtsV2StateCountingLedger >> released [
	^ released
]

{ #category : #accounting }
GtsV2StateCountingLedger >> reserveEncryptions: count [
	(exhausted or: [ encryptionLimit notNil and: [ encryptions + count > encryptionLimit ] ])
		ifTrue: [ ^ (GtsV2StateCapacity resource: 'encryptions' requested: count) signal ].
	encryptions := encryptions + count
]

{ #category : #accounting }
GtsV2StateCountingLedger >> reserveFailedOpen [
	exhausted ifTrue: [ ^ (GtsV2StateCapacity resource: 'failed_opens' requested: failedOpens + 1) signal ].
	failedOpens := failedOpens + 1
]

{ #category : #accounting }
GtsV2StateCountingLedger >> releaseSuccessfulOpen [
	released := released + 1
]
