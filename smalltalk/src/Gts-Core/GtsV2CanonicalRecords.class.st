"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalRecords,
	#superclass : #Object,
	#instVars : [ 'ground', 'ids' ],
	#category : #'Gts-Core'
}

{ #category : #encoding }
GtsV2CanonicalRecords class >> framesOfBindings: bindings suppressions: entries ground: groundTerms ids: termIds [
	"The canonical binding and suppression frames (P3 11.3, 11.4) as { type. content. payload }: the sorted distinct encoded records, at most 2^20 per frame. bindings are { term. referent } and entries { kind. terms. graph. referent } of a fold of records; termIds maps a pooled term to its canonical identifier."
	^ self new ground: groundTerms ids: termIds; framesOfBindings: bindings suppressions: entries
]

{ #category : #initialization }
GtsV2CanonicalRecords >> ground: groundTerms ids: termIds [
	ground := groundTerms.
	ids := termIds
]

{ #category : #encoding }
GtsV2CanonicalRecords >> framesOfBindings: bindings suppressions: entries [
	| frames |
	frames := OrderedCollection new.
	{ 6 -> (bindings collect: [ :binding | { { #slot. binding first }. (self referentBody: binding second) } ]).
		7 -> (entries collect: [ :entry | self suppressionBody: entry ]) } do: [ :each |
		| encoded sorted |
		encoded := (each value collect: [ :body | self encode: body ]) asSet asArray.
		sorted := encoded sort: [ :left :right | (GtsCose compareBytes: left with: right) <= 0 ].
		1 to: sorted size by: GtsV2CanonicalRows rowsPerFrame do: [ :start |
			| batch |
			batch := sorted copyFrom: start to: (start + GtsV2CanonicalRows rowsPerFrame - 1 min: sorted size).
			frames add: { each key. { batch size }. (ByteArray streamContents: [ :stream |
				stream nextPutAll: (self arrayHead: batch size).
				batch do: [ :record | stream nextPutAll: record ] ]) } ] ].
	^ frames
]

{ #category : #bodies }
GtsV2CanonicalRecords >> referentBody: referent [
	referent first = #blob ifTrue: [ ^ { 1. { referent second. referent third } } ].
	^ { (referent first = #frame ifTrue: [ 2 ] ifFalse: [ 3 ]). referent second }
]

{ #category : #bodies }
GtsV2CanonicalRecords >> suppressionBody: entry [
	"{ kind. target } as the suppression frame of P3 11.4 holds it."
	| kind slots |
	kind := entry first.
	slots := entry second collect: [ :leaf | { #slot. leaf } ].
	kind = 5 ifTrue: [ ^ { kind. { entry fourth second. entry fourth third } } ].
	kind = 8 ifTrue: [ ^ { kind. { slots first. (self referentBody: entry fourth) } } ].
	(#(2 6 7) includes: kind) ifTrue: [
		^ { kind. slots asArray , { (entry third ifNil: [ { 1 } ] ifNotNil: [ :name | { 2. { #slot. name } } ]) } } ].
	^ { kind. slots first }
]

{ #category : #encoding }
GtsV2CanonicalRecords >> encode: body [
	^ ByteArray streamContents: [ :stream | self write: body on: stream ]
]

{ #category : #encoding }
GtsV2CanonicalRecords >> write: field on: stream [
	field isArray ifFalse: [ ^ GtsCborWriter write: field on: stream ].
	(field notEmpty and: [ field first == #slot ]) ifTrue: [ ^ self writeSlot: field second on: stream ].
	stream nextPutAll: (self arrayHead: field size).
	field do: [ :child | self write: child on: stream ]
]

{ #category : #encoding }
GtsV2CanonicalRecords >> writeSlot: leaf on: stream [
	| term |
	leaf isInteger ifTrue: [ ^ GtsCborWriter write: { 1. (ids at: leaf) } on: stream ].
	term := ground at: leaf second + 1.
	term first = #pair
		ifTrue: [ self write: { 2. { term second. term third } } on: stream ]
		ifFalse: [
			self write: { 3. { { #slot. term second }. { #slot. term third }. { #slot. term fourth } } } on: stream ]
]

{ #category : #encoding }
GtsV2CanonicalRecords >> arrayHead: count [
	count < 24 ifTrue: [ ^ ByteArray with: 16r80 + count ].
	count < 256 ifTrue: [ ^ ByteArray with: 16r98 with: count ].
	count < 65536 ifTrue: [ ^ ByteArray with: 16r99 with: count >> 8 with: (count bitAnd: 255) ].
	count < 4294967296 ifTrue: [ ^ ByteArray with: 16r9A with: count >> 24 with: ((count >> 16) bitAnd: 255) with: ((count >> 8) bitAnd: 255) with: (count bitAnd: 255) ].
	^ (ByteArray with: 16r9B) , (count asByteArrayOfSize: 8)
]
