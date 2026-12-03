"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CborDiff,
	#superclass : #Object,
	#category : #'Gts-Tests'
}

{ #category : #constants }
GtsV2CborDiff class >> schema [
	"Names of the fields of the P7 records by kind, and the kind of the children that have one."
	^ Dictionary new
		at: #read put: { #(readers registry_version profiles capacity marks inputs file). { 7 -> #file } };
		at: #file put: { #(tag segments findings content_digest visible end left_out). { 2 -> #segments. 3 -> #findings } };
		at: #segments put: { #(). { 0 -> #segment } };
		at: #findings put: { #(). { 0 -> #finding } };
		at: #segment put: { #(ordinal offset length opener header_identifier registry_version hash_algorithm profile integrity authenticity anchored_frames committed_frames authenticated_frames transparent_frames canonical content_digest frames findings). { 17 -> #frames. 18 -> #findings } };
		at: #frames put: { #(). { 0 -> #frame } };
		at: #frame put: { #(position offset length frame_type link payload stored signatures fold rebuilds findings). { 11 -> #findings } };
		at: #finding put: { #(code reason subject position offset length count). {} };
		yourself
]

{ #category : #comparing }
GtsV2CborDiff class >> firstDifferenceBetween: expected and: actual [
	"The path of the first difference between two decoded CBOR values, with the two values, or nil when they are equal."
	^ self new compare: expected with: actual kind: #read path: ''
]

{ #category : #comparing }
GtsV2CborDiff >> compare: expected with: actual kind: kind path: path [
	| schema names children |
	(self isList: expected) ifFalse: [
		^ (self isEqual: expected to: actual) ifTrue: [ nil ] ifFalse: [ self describe: path expected: expected actual: actual ] ].
	(self isList: actual) ifFalse: [ ^ self describe: path expected: expected actual: actual ].
	schema := self class schema at: kind ifAbsent: [ nil ].
	names := schema ifNil: [ #() ] ifNotNil: [ schema first ].
	children := schema ifNil: [ #() ] ifNotNil: [ schema second ].
	1 to: (expected size min: actual size) do: [ :index |
		| name childKind found |
		name := index <= names size
			ifTrue: [ names at: index ]
			ifFalse: [ '[', (index - 1) printString, ']' ].
		childKind := (#(segments findings frames) includes: kind)
			ifTrue: [ name := '[', (index - 1) printString, ']'. children first value ]
			ifFalse: [ (children detect: [ :each | each key = index ] ifNone: [ nil ]) ifNotNil: [ :each | each value ] ].
		found := self compare: (expected at: index) with: (actual at: index)
			kind: (childKind ifNil: [ #leaf ])
			path: path, ((path isEmpty or: [ name first = $[ ]) ifTrue: [ '' ] ifFalse: [ '.' ]), name.
		found ifNotNil: [ ^ found ] ].
	expected size = actual size ifFalse: [
		^ path, ' length expected ', expected size printString, ' actual ', actual size printString,
			' | expected ', (self short: expected), ' | actual ', (self short: actual) ].
	^ nil
]

{ #category : #private }
GtsV2CborDiff >> isList: value [
	^ value isArray or: [ value isKindOf: OrderedCollection ]
]

{ #category : #private }
GtsV2CborDiff >> isEqual: expected to: actual [
	^ (expected isKindOf: ByteArray)
		ifTrue: [ (actual isKindOf: ByteArray) and: [ expected = actual ] ]
		ifFalse: [ expected = actual and: [ expected class == actual class or: [ expected isNumber ] ] ]
]

{ #category : #private }
GtsV2CborDiff >> describe: path expected: expected actual: actual [
	^ path, ' expected ', (self short: expected), ' actual ', (self short: actual)
]

{ #category : #private }
GtsV2CborDiff >> short: value [
	| text |
	text := (value isKindOf: ByteArray)
		ifTrue: [ 'h', (GtsHex encode: value) ]
		ifFalse: [ value printString ].
	^ text size > 360 ifTrue: [ (text copyFrom: 1 to: 360), '...' ] ifFalse: [ text ]
]
