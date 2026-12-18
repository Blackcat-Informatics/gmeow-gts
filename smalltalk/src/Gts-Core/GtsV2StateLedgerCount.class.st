"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateLedgerCount,
	#superclass : #GtsV2StateKeyLedger,
	#instVars : [ 'inner', 'uses' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateLedgerCount class >> over: ledger [
	"Counts the reservations that precede each use of a secret under ledger, a GtsV2StateKeyLedger. A reservation that the ledger refuses is not counted."
	^ self new setInner: ledger
]

{ #category : #initialization }
GtsV2StateLedgerCount >> setInner: ledger [
	inner := ledger.
	uses := 0
]

{ #category : #accessing }
GtsV2StateLedgerCount >> uses [
	^ uses
]

{ #category : #accounting }
GtsV2StateLedgerCount >> reserveEncryptions: count [
	inner reserveEncryptions: count.
	uses := uses + count
]

{ #category : #accounting }
GtsV2StateLedgerCount >> reserveFailedOpen [
	inner reserveFailedOpen.
	uses := uses + 1
]

{ #category : #accounting }
GtsV2StateLedgerCount >> releaseSuccessfulOpen [
	^ inner releaseSuccessfulOpen
]
