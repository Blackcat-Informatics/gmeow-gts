"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateReleaseFold,
	#superclass : #Object,
	#instVars : [ 'names', 'members' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateReleaseFold class >> frames: frames commit: commitOffset [
	"The IRIs bound to blobs and the blob members declared before the commit at the 0-based offset commitOffset. frames is an Array of { offset. frame type. content field. decoded payload } of the folded frames in file order: terms (1), bindings (6), blob (9) and pack (13) frames. Signals GtsV2StateInvalid for malformed or unsupported release content."
	^ self new fold: frames commit: commitOffset
]

{ #category : #folding }
GtsV2StateReleaseFold >> fold: frames commit: commitOffset [
	| iris next |
	names := Dictionary new.
	members := Dictionary new.
	iris := Dictionary new.
	next := 0.
	frames do: [ :frame | | type |
		type := frame at: 2.
		[
			type = 1 ifTrue: [ next := self readTerms: frame into: iris from: next ].
			type = 6 ifTrue: [ self readBindings: frame iris: iris ].
			(type = 9 or: [ type = 13 ]) ifTrue: [ self readBlobs: frame commit: commitOffset ].
			(#(1 6 9 13) includes: type) ifFalse: [ GtsV2StateInvalid reason: 'unsupported release content' ] ]
			on: GtsV2EnvelopeError, GtsV2FramingError
			do: [ :refusal | ^ GtsV2StateInvalid reason: 'release frame ', type printString ] ]
]

{ #category : #folding }
GtsV2StateReleaseFold >> readTerms: frame into: iris from: base [
	"The id after the terms of the frame; each IRI of the frame is entered in iris under its id."
	| header payload next |
	header := GtsV2TermsContent read: (frame at: 3) expecting: base newer: false.
	header problem ifNotNil: [ :reason | ^ GtsV2StateInvalid reason: 'terms frame' ].
	payload := GtsV2TermsPayload read: (frame at: 4) content: header newer: false.
	next := base.
	payload blocks do: [ :block |
		block first = 1 ifTrue: [
			payload textsOf: block second do: [ :index :octets |
				iris at: next + index - 1 put: (GtsV2RdfColumns utf8: octets) ] ].
		next := next + block second first size ].
	^ next
]

{ #category : #folding }
GtsV2StateReleaseFold >> readBindings: frame iris: iris [
	"Enter each binding of an IRI to an algorithm 1 blob; any other leaf or referent binds no name."
	(GtsV2RecordsContent entriesOfType: 6 content: (frame at: 3) bytes: (frame at: 4)) do: [ :entry | | program referent text |
		program := entry second first.
		referent := entry third.
		(program size = 1 and: [ program first first = 1 and: [ referent first = #blob and: [ referent second = 1 ] ] ])
			ifTrue: [
				text := iris at: program first second ifAbsent: [ nil ].
				text ifNotNil: [ (names at: text ifAbsentPut: [ Set new ]) add: referent last ] ] ]
]

{ #category : #folding }
GtsV2StateReleaseFold >> readBlobs: frame commit: commitOffset [
	"Keep the blob members of a frame that precedes the commit."
	| found |
	found := GtsV2BlobFold membersOfFrameType: (frame at: 2) content: (frame at: 3) bytes: (frame at: 4).
	(frame first < commitOffset) ifTrue: [
		found do: [ :member |
			member first = 2 ifTrue: [ members at: member second put: member fourth ] ] ]
]

{ #category : #accessing }
GtsV2StateReleaseFold >> names [
	"A Dictionary from each IRI to the Set of digests of the algorithm 1 blobs that it is bound to."
	^ names
]

{ #category : #accessing }
GtsV2StateReleaseFold >> members [
	"A Dictionary from the digest of each blob member declared before the commit to its body."
	^ members
]
