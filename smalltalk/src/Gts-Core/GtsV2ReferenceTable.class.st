"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ReferenceTable,
	#superclass : #Object,
	#instVars : [ 'entries', 'readerRegistry' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2ReferenceTable class >> readerRegistry: aVersion [
	"The lookup table of one segment for the stored_reference of P1 3.1a, held by a reader of the registry version."
	^ self new setReaderRegistry: aVersion
]

{ #category : #initialization }
GtsV2ReferenceTable >> setReaderRegistry: aVersion [
	readerRegistry := aVersion.
	entries := OrderedCollection new
]

{ #category : #testing }
GtsV2ReferenceTable >> wants: event [
	"Whether the decoded bytes of the ordinary frame may be the target of a later reference."
	^ readerRegistry >= 3 and: [
		event segmentRegistry >= 3 and: [
			event frame problem isNil and: [
				event frame isReferenceEligible and: [ event frame payload isReference not ] ] ] ]
]

{ #category : #recording }
GtsV2ReferenceTable >> note: event [
	"Add an ordinary frame, in the order in which the segment delimits them (P1-40c): a frame that is not transparent and has an effective identifier."
	(event frame isTransparent or: [ event effectiveIdentifier isNil ]) ifTrue: [ ^ self ].
	entries add: { event frameType. event frame problem isNil and: [ event frame payload isReference not ]. event link. event payload }
]

{ #category : #lookup }
GtsV2ReferenceTable >> targetAt: position type: type [
	"The payload result of the target of a reference of the frame type at an ordinary position of this segment (P1-40c, step 1), or a damaged result when no direct, linked frame of the type stands there."
	| entry result |
	position >= entries size ifTrue: [ ^ self damaged ].
	entry := entries at: position + 1.
	(entry first = type and: [ entry second and: [ #(linked healed) includes: entry third ] ])
		ifFalse: [ ^ self damaged ].
	result := entry fourth.
	(result state = #unchecked or: [ result deepBytes notNil ]) ifTrue: [ ^ result ].
	(result state = #damaged or: [ result decoded isNil ]) ifTrue: [ ^ self damaged ].
	^ result
]

{ #category : #private }
GtsV2ReferenceTable >> damaged [
	^ GtsV2PayloadResult state: #damaged reason: 'reference_target' count: nil
]
