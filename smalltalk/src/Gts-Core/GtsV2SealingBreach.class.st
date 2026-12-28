"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealingBreach,
	#superclass : #Object,
	#instVars : [ 'opener', 'indexes', 'holdsSealing' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2SealingBreach class >> opener: event [
	"The state of P8-28 over one segment: what a keys or sealed frame anywhere in it forbids."
	^ self new setOpener: event
]

{ #category : #initialization }
GtsV2SealingBreach >> setOpener: event [
	opener := event.
	indexes := OrderedCollection new.
	holdsSealing := false
]

{ #category : #observing }
GtsV2SealingBreach >> observe: event at: position reader: reader [
	"The frame types count in a segment of any version, where the reader holds them (P1 2.6, a frame item has a type by its element 1 alone)."
	| type |
	(event frame isNil or: [ opener effectiveIdentifier isNil ]) ifTrue: [ ^ self ].
	type := event frameType ifNil: [ ^ self ].
	(reader >= 2 and: [ type between: 17 and: 18 ]) ifTrue: [ holdsSealing := true ].
	(type = 15 or: [ reader >= 3 and: [ type = 21 ] ]) ifTrue: [ indexes add: event -> position ]
]

{ #category : #enumerating }
GtsV2SealingBreach >> headerDo: aBlock [
	"The opener where it states a canonical form that the segment may not claim."
	(holdsSealing and: [ opener opener notNil and: [ opener opener statesCanonicalForm ] ])
		ifTrue: [ aBlock value: opener ]
]

{ #category : #enumerating }
GtsV2SealingBreach >> indexesDo: aBlock [
	"Each closing index of the segment with its position, where the segment may hold none."
	holdsSealing ifTrue: [ indexes do: [ :pair | aBlock value: pair key value: pair value ] ]
]
