"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2PublicationClose,
	#superclass : #Object,
	#instVars : [ 'cursor', 'origin' ],
	#category : #'Gts-Core'
}

{ #category : #validation }
GtsV2PublicationClose class >> holdsFor: items before: locatorOffset [
	"Whether no check contradicts the dedicated close that a snapshot locator claims (P1 2.6a step 3, P10 QD-3): the minimal registry 3 header, one plain unsigned role 1 root and one plain unsigned commit of both, within 418 octets. items holds the wire events of the opener and the two items after it. A check that a capacity prevents gives no contradiction."
	| opener root commit range |
	opener := items first.
	root := items second.
	commit := items third.
	(locatorOffset - opener offset <= 418 and: [ opener kind = #header and: [ opener opener notNil and: [
		opener opener isMinimal and: [ opener opener registry = 3 ] ] ] ]) ifFalse: [ ^ false ].
	((self isPlain: root type: 19) and: [ self isPlain: commit type: 14 ]) ifFalse: [ ^ false ].
	range := GtsV2Range new.
	range add: opener effectiveIdentifier; add: root effectiveIdentifier.
	commit frame content encodedBytes = (GtsCborWriter encode: { 1. range root }) ifFalse: [ ^ false ].
	commit frame payload sealedDecodedLength = 0 ifFalse: [ ^ false ].
	root payload state = #unchecked ifTrue: [ ^ true ].
	^ self new isRoot: root frame payload sealedStoredBytes at: root offset
]

{ #category : #private }
GtsV2PublicationClose class >> isPlain: event type: type [
	"A linked frame of the type with a valid envelope, plain storage, no signature and a payload that no check refutes."
	| frame |
	frame := event frame.
	^ event frameType = type and: [ frame problem isNil and: [ event link = #linked and: [
		event payload state ~= #damaged and: [ frame payload sealedStorageTag = 1 and: [
			frame signatureRecords list hasNext not ] ] ] ] ]
]

{ #category : #validation }
GtsV2PublicationClose >> isRoot: bytes at: offset [
	"The root payload [1, [1, default: option(binding), directory: located]] of a frame at an offset."
	cursor := GtsV2PayloadCursor on: bytes.
	origin := offset.
	[
		cursor requireArray: 2.
		self require: (cursor readHead: 0) = 1.
		cursor requireArray: 3.
		self require: (cursor readHead: 0) = 1.
		cursor readOptionDo: [
			cursor requireArray: 4.
			cursor readDigest.
			self require: ((cursor readHead: 0) between: 1 and: 2).
			self require: self located second <= 4096.
			cursor readOptionDo: [ self located ] ].
		self require: self located max <= 4096.
		cursor requireEnd ] on: GtsV2EnvelopeError , GtsV2FramingError do: [ :error | ^ false ].
	^ true
]

{ #category : #private }
GtsV2PublicationClose >> require: aBoolean [
	aBoolean ifFalse: [ GtsV2EnvelopeError signal: 'out_of_range' ]
]

{ #category : #private }
GtsV2PublicationClose >> located [
	"A location relative to the parent frame, with 0 < encoded length <= back <= origin (P10 QD-2). Answers { encoded length. decoded length }."
	| back encoded |
	cursor requireArray: 4.
	cursor readDigest.
	back := cursor readHead: 0.
	encoded := cursor readHead: 0.
	self require: (encoded > 0 and: [ encoded <= back and: [ back <= origin ] ]).
	^ { encoded. cursor readHead: 0 }
]
