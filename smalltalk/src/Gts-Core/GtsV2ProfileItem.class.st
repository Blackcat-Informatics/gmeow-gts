"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ProfileItem,
	#superclass : #Object,
	#instVars : [ 'position', 'offset', 'size', 'kind', 'transparent', 'frameType', 'identified', 'validCommit', 'envelopeRead', 'decodedLength', 'storedSizes', 'parityFirst', 'parityEnd', 'parityDamaged', 'signaturesMalformed' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2ProfileItem class >> of: event position: aPosition validCommit: aBoolean [
	"The facts of an item of a segment that the checks of a profile judge: a frame, an opaque item or a damaged region, which count in the stream of P5, or the opener."
	^ self new setEvent: event position: aPosition validCommit: aBoolean
]

{ #category : #initialization }
GtsV2ProfileItem >> setEvent: event position: aPosition validCommit: aBoolean [
	| frame |
	position := aPosition.
	offset := event offset.
	size := event end - event offset.
	kind := #item.
	transparent := false.
	identified := false.
	validCommit := aBoolean.
	envelopeRead := false.
	parityDamaged := false.
	signaturesMalformed := false.
	frame := event frame.
	frame ifNil: [ ^ self ].
	kind := #frame.
	transparent := frame isTransparent.
	frameType := event frameType.
	identified := event effectiveIdentifier notNil.
	envelopeRead := event problem isNil.
	signaturesMalformed := frame signatureRecords isNil.
	envelopeRead ifFalse: [ ^ self ].
	decodedLength := frame payload sealedDecodedLength.
	storedSizes := frame payload storedSizes.
	frameType = 16 ifFalse: [ ^ self ].
	parityDamaged := event isDamagedParity.
	(GtsV2ParityChecks parityContentOf: frame) ifNotNil: [ :content |
		parityFirst := content second.
		parityEnd := content third ]
]

{ #category : #accessing }
GtsV2ProfileItem >> position [
	^ position
]

{ #category : #accessing }
GtsV2ProfileItem >> offset [
	^ offset
]

{ #category : #accessing }
GtsV2ProfileItem >> size [
	^ size
]

{ #category : #accessing }
GtsV2ProfileItem >> frameType [
	^ frameType
]

{ #category : #accessing }
GtsV2ProfileItem >> decodedLength [
	^ decodedLength
]

{ #category : #accessing }
GtsV2ProfileItem >> storedSizes [
	"The lengths of the stored payload, the content element and the signatures element, in that order."
	^ storedSizes
]

{ #category : #accessing }
GtsV2ProfileItem >> parityFirst [
	^ parityFirst
]

{ #category : #accessing }
GtsV2ProfileItem >> parityEnd [
	^ parityEnd
]

{ #category : #testing }
GtsV2ProfileItem >> isFrame [
	^ kind = #frame
]

{ #category : #testing }
GtsV2ProfileItem >> isOrdinary [
	"A frame that is not transparent."
	^ kind = #frame and: [ transparent not ]
]

{ #category : #testing }
GtsV2ProfileItem >> isCounted [
	"Whether the frame is an ordinary frame for a count: it has an effective identifier (P1, the predecessor and transparent frames)."
	^ self isOrdinary and: [ identified ]
]

{ #category : #testing }
GtsV2ProfileItem >> isTransparent [
	^ transparent
]

{ #category : #testing }
GtsV2ProfileItem >> isValidCommit [
	^ validCommit
]

{ #category : #testing }
GtsV2ProfileItem >> hasEnvelope [
	"Whether the item passes the envelope test of P1."
	^ envelopeRead
]

{ #category : #testing }
GtsV2ProfileItem >> isDamagedParity [
	^ parityDamaged
]

{ #category : #testing }
GtsV2ProfileItem >> signaturesMalformed [
	"Whether the signatures field of the frame is malformed (P6): the frame has no signature result."
	^ signaturesMalformed
]
