"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedView,
	#superclass : #Object,
	#instVars : [ 'position', 'ordinal', 'transparent', 'sealed', 'keyIndex', 'resolved', 'pack', 'packUnits', 'memberFrame', 'memberIndex' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2SealedView class >> position: position ordinal: ordinal transparent: transparent [
	"One frame of a segment as P8-62 to P8-45 see it; ordinal is nil for a frame with no effective identifier. A view is not sealed until it is marked so."
	^ self new setPosition: position ordinal: ordinal transparent: transparent
]

{ #category : #initialization }
GtsV2SealedView >> setPosition: aPosition ordinal: anOrdinal transparent: aBoolean [
	position := aPosition.
	ordinal := anOrdinal.
	transparent := aBoolean.
	sealed := false.
	resolved := false.
	pack := false.
	memberFrame := false
]

{ #category : #accessing }
GtsV2SealedView >> position [
	^ position
]

{ #category : #accessing }
GtsV2SealedView >> ordinal [
	^ ordinal
]

{ #category : #testing }
GtsV2SealedView >> isTransparent [
	^ transparent
]

{ #category : #testing }
GtsV2SealedView >> isSealed [
	^ sealed
]

{ #category : #accessing }
GtsV2SealedView >> keyIndex [
	"The key index a sealed frame is under, judged on the envelope alone; nil for an unattributed sealed frame."
	^ keyIndex
]

{ #category : #testing }
GtsV2SealedView >> isResolved [
	"A sealed frame that was opened to an inner frame, whatever step ended its opening (P8-62)."
	^ resolved
]

{ #category : #testing }
GtsV2SealedView >> isPack [
	^ pack
]

{ #category : #accessing }
GtsV2SealedView >> packUnits [
	"For a pack whose members are counted, a Dictionary from the member index to the unit digest of each chunk and blob member; nil otherwise."
	^ packUnits
]

{ #category : #testing }
GtsV2SealedView >> isMemberFrame [
	"A resolved sealed frame of inner type sealed_members, whatever its outcome of P8-43."
	^ memberFrame
]

{ #category : #accessing }
GtsV2SealedView >> memberIndex [
	"The GtsV2SealedMemberIndex of a member frame that passes P8-43, else nil."
	^ memberIndex
]

{ #category : #marking }
GtsV2SealedView >> markSealedUnder: aKeyIndex [
	sealed := true.
	keyIndex := aKeyIndex
]

{ #category : #marking }
GtsV2SealedView >> markResolved [
	resolved := true
]

{ #category : #marking }
GtsV2SealedView >> markPackUnits: units [
	pack := true.
	packUnits := units
]

{ #category : #marking }
GtsV2SealedView >> markMemberFrame: anIndex [
	memberFrame := true.
	memberIndex := anIndex
]
