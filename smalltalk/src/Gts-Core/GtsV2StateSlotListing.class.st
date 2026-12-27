"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateSlotListing,
	#superclass : #Object,
	#instVars : [ 'offset', 'length', 'identifier', 'generation' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateSlotListing class >> offset: offset length: length identifier: identifier generation: generation [
	"The extent, identifier and generation of one slot as the caller admits them; the offset is the 0-based absolute offset of the frame."
	^ self new setOffset: offset length: length identifier: (GtsV2StateRecord octets: identifier) generation: generation
]

{ #category : #initialization }
GtsV2StateSlotListing >> setOffset: anOffset length: aLength identifier: anIdentifier generation: aGeneration [
	offset := anOffset.
	length := aLength.
	identifier := anIdentifier.
	generation := aGeneration
]

{ #category : #accessing }
GtsV2StateSlotListing >> offset [
	^ offset
]

{ #category : #accessing }
GtsV2StateSlotListing >> length [
	^ length
]

{ #category : #accessing }
GtsV2StateSlotListing >> identifier [
	^ identifier
]

{ #category : #accessing }
GtsV2StateSlotListing >> generation [
	"The generation of the page, or of the decision."
	^ generation
]
