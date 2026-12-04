"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedInputRefused,
	#superclass : #Error,
	#instVars : [ 'reason', 'index' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2SealedInputRefused class >> reason: reason index: index [
	^ self new setReason: reason index: index
]

{ #category : #initialization }
GtsV2SealedInputRefused >> setReason: aReason index: anIndex [
	reason := aReason.
	index := anIndex.
	messageText := 'sealing input refused: ', aReason, ' at entry ', anIndex printString
]

{ #category : #accessing }
GtsV2SealedInputRefused >> reason [
	"duplicate_segment_key, duplicate_recipient_key or recipient_key_mismatch (P2, sealing_refusal_reason)."
	^ reason
]

{ #category : #accessing }
GtsV2SealedInputRefused >> index [
	^ index
]
