"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalStructure,
	#superclass : #Object,
	#instVars : [ 'items', 'packKinds', 'position', 'pending' ],
	#classVars : [ 'Checks', 'Order' ],
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2CanonicalStructure class >> spanLength [
	^ 1 bitShift: 22
]

{ #category : #constants }
GtsV2CanonicalStructure class >> checks [
	"The structure check that a frame kind (0 for the value region) belongs to."
	^ Checks ifNil: [ Checks := Dictionary new
		at: 0 put: #value_region; at: 1 put: #terms; at: 2 put: #rows; at: 3 put: #rows; at: 4 put: #rows; at: 5 put: #rows;
		at: 6 put: #bindings; at: 7 put: #suppression; at: 8 put: #blob_region; at: 9 put: #blob_region; at: 10 put: #blob_region;
		at: 11 put: #value_region; at: 12 put: #blob_region; at: 13 put: #blob_region; at: 14 put: #commit; at: 15 put: #index;
		yourself ]
]

{ #category : #constants }
GtsV2CanonicalStructure class >> order [
	"The rank of each item kind in a canonical segment."
	^ Order ifNil: [
		Order := Dictionary new.
		(#(0 13 12 1 2 3 4 5 6 7 14 15), #(#offsets #locator)) doWithIndex: [ :kind :rank | Order at: kind put: rank ].
		Order ]
]

{ #category : #checking }
GtsV2CanonicalStructure class >> items: items [
	^ self new setItems: items
]

{ #category : #initialization }
GtsV2CanonicalStructure >> setItems: anArray [
	items := anArray.
	packKinds := self packKindsOf: anArray.
	position := 1.
	pending := anArray first size
]

{ #category : #private }
GtsV2CanonicalStructure >> packKindsOf: anArray [
	| region kinds |
	region := 13.
	kinds := Dictionary new.
	anArray size - 1 to: 1 by: -1 do: [ :at |
		| item |
		item := anArray at: at + 1.
		item frameType = 13 ifTrue: [
			(item members ifNil: [ #() ]) detect: [ :kind | kind = 4 or: [ kind = 2 or: [ kind = 3 ] ] ] ifFound: [ :kind |
				region := kind = 4 ifTrue: [ 0 ] ifFalse: [ 13 ] ].
			kinds at: at put: region ] ].
	^ kinds
]

{ #category : #private }
GtsV2CanonicalStructure >> wrongKind: kind [
	^ (kind notNil and: [ kind between: 8 and: 11 ]) ifTrue: [ self class checks at: kind ] ifFalse: [ #frame_sequence ]
]

{ #category : #private }
GtsV2CanonicalStructure >> kindAt: at [
	^ packKinds at: at ifAbsent: [ (items at: at + 1) frameType ]
]

{ #category : #private }
GtsV2CanonicalStructure >> take: kind frameKind: frameKind [
	"The item at the position when it is of the kind; otherwise answers the check and position that differ as { check. position }."
	| item actual |
	position = items size ifTrue: [ GtsV2CanonicalMismatch new position: position check: #frame_sequence; signal ].
	item := items at: position + 1.
	actual := self kindAt: position.
	(item kind ~~ kind or: [ actual ~= frameKind ]) ifTrue: [
		GtsV2CanonicalMismatch new position: position check: (self wrongKind: actual); signal ].
	position := position + 1.
	^ item
]

{ #category : #private }
GtsV2CanonicalStructure >> parityDue: size closing: closing [
	| spans total |
	total := pending + size.
	spans := total // self class spanLength.
	pending := total \\ self class spanLength.
	(closing and: [ pending > 0 ]) ifTrue: [ spans := spans + 1. pending := 0 ].
	^ spans
]

{ #category : #comparing }
GtsV2CanonicalStructure >> frame: kind encoded: encoded labelled: labelled [
	"Take the next frame and compare it with the canonical one { type. content. payload }; answers its identifier."
	| at item matches |
	at := position.
	item := self take: #frame frameKind: kind.
	(item content isNil or: [ item decoded isNil ]) ifTrue: [
		GtsArchiveError signal: 'structure check requires the verified ordinary frame' ].
	matches := kind = 15
		ifTrue: [ self index: item decoded matches: encoded third labelled: labelled ]
		ifFalse: [ item decoded = encoded third ].
	((item content = (GtsCborWriter encode: encoded second)) and: [ matches ]) ifFalse: [
		GtsV2CanonicalMismatch new position: at check: (self class checks at: kind); detail: { item content. (GtsCborWriter encode: encoded second). item decoded. encoded third }; signal ].
	(self parityDue: item size closing: kind = 15) timesRepeat: [ self take: #frame frameKind: 16 ].
	^ item identifier
]

{ #category : #comparing }
GtsV2CanonicalStructure >> index: actual matches: expected labelled: labelled [
	| fields canonical |
	fields := GtsV2CanonicalWire childrenOf: actual count: 6.
	fields isEmpty ifTrue: [ ^ false ].
	canonical := GtsV2CanonicalWire childrenOf: expected count: 6.
	(labelled and: [
		fields third ~= canonical third or: [
			(fields fifth first: (4 min: fields fifth size)) ~= #[16r82 2 16r58 16r20] or: [ fields fifth size ~= 36 ] ] ]) ifTrue: [ ^ false ].
	^ #(1 2 4 6) allSatisfy: [ :index | (fields at: index) = (canonical at: index) ]
]

{ #category : #comparing }
GtsV2CanonicalStructure >> finish [
	self take: #offsets frameKind: nil.
	self take: #locator frameKind: nil.
	position < items size ifTrue: [
		GtsV2CanonicalMismatch new position: position check: (self wrongKind: (self kindAt: position)); signal ]
]

{ #category : #accessing }
GtsV2CanonicalStructure >> pending [ ^ pending ]

{ #category : #accessing }
GtsV2CanonicalStructure >> items [ ^ items ]

{ #category : #checking }
GtsV2CanonicalStructure >> firstWithIncompleteFold: failed [
	"The first difference of a segment with a counted failure, from its item sequence alone: { check. position }."
	| closingIndex previous spans order |
	order := self class order.
	closingIndex := (items size - 1 to: 1 by: -1) detect: [ :at | (items at: at + 1) frameType = 15 ] ifNone: [ nil ].
	previous := #header.
	spans := 0.
	1 to: failed - 1 do: [ :at |
		| item frameKind kind |
		item := items at: at + 1.
		frameKind := self kindAt: at.
		spans > 0
			ifTrue: [
				(item kind ~~ #frame or: [ frameKind ~= 16 ]) ifTrue: [ ^ { self wrongKind: frameKind. at } ].
				spans := spans - 1 ]
			ifFalse: [
				(frameKind = 16 and: [ item kind == #frame and: [ previous = 15 and: [ pending > 0 ] ] ])
					ifTrue: [ pending := 0 ]
					ifFalse: [
						(frameKind notNil and: [ frameKind between: 8 and: 11 ]) ifTrue: [ ^ { self wrongKind: frameKind. at } ].
						kind := item kind == #frame ifTrue: [ frameKind ] ifFalse: [ item kind ].
						(kind isNil or: [ (order includesKey: kind) not or: [
							(order at: kind) < (order at: previous ifAbsent: [ -1 ]) or: [
							(kind = 14 and: [ previous = 14 ]) or: [
							(self requiredBefore: kind) notNil and: [ (self requiredBefore: kind) ~= previous ] ] ] ] ]) ifTrue: [ ^ { #frame_sequence. at } ].
						previous := kind.
						item kind == #frame ifTrue: [ spans := self parityDue: item size closing: at = closingIndex ] ] ] ].
	^ { (self kindAt: failed) ifNil: [ #frame_sequence ] ifNotNil: [ :kind | self class checks at: kind ifAbsent: [ #frame_sequence ] ]. failed }
]

{ #category : #private }
GtsV2CanonicalStructure >> requiredBefore: kind [
	kind = 15 ifTrue: [ ^ 14 ].
	kind = #offsets ifTrue: [ ^ 15 ].
	kind = #locator ifTrue: [ ^ #offsets ].
	^ nil
]
