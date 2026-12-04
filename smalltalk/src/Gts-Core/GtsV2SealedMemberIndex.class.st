"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedMemberIndex,
	#superclass : #Object,
	#instVars : [ 'position', 'ordinal', 'keyIndex', 'first', 'entries' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2SealedMemberIndex class >> position: position ordinal: ordinal keyIndex: keyIndex first: first entries: entries [
	"An opened sealed member index (P8 8.3) whose content and payload pass P8-43; entries are { unit digest. pack ordinal. member index } in the order stated."
	^ self new setPosition: position ordinal: ordinal keyIndex: keyIndex first: first entries: entries
]

{ #category : #initialization }
GtsV2SealedMemberIndex >> setPosition: aPosition ordinal: anOrdinal keyIndex: aKeyIndex first: aFirst entries: someEntries [
	position := aPosition.
	ordinal := anOrdinal.
	keyIndex := aKeyIndex.
	first := aFirst.
	entries := someEntries
]

{ #category : #accessing }
GtsV2SealedMemberIndex >> position [
	^ position
]

{ #category : #accessing }
GtsV2SealedMemberIndex >> ordinal [
	^ ordinal
]

{ #category : #accessing }
GtsV2SealedMemberIndex >> keyIndex [
	^ keyIndex
]

{ #category : #accessing }
GtsV2SealedMemberIndex >> first [
	^ first
]

{ #category : #accessing }
GtsV2SealedMemberIndex >> entries [
	^ entries
]
