"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingBytes,
	#superclass : #Object,
	#instVars : [ 'pieces', 'pending' ],
	#category : #'Gts-Core'
}

{ #category : #initialization }
GtsV2LabellingBytes >> initialize [
	super initialize.
	pieces := OrderedCollection new.
	pending := WriteStream on: (ByteArray new: 64)
]

{ #category : #writing }
GtsV2LabellingBytes >> nextPut: byte [
	pending nextPut: byte
]

{ #category : #writing }
GtsV2LabellingBytes >> nextPutAll: bytes [
	"Small fields share a buffer. Large term and payload bytes stay shared across their occurrences."
	bytes size >= 1024
		ifTrue: [ self flush. pieces add: bytes ]
		ifFalse: [
			pending nextPutAll: bytes.
			pending position >= 4096 ifTrue: [ self flush ] ]
]

{ #category : #writing }
GtsV2LabellingBytes >> blank: rank [
	self flush.
	pieces add: rank
]

{ #category : #private }
GtsV2LabellingBytes >> flush [
	pending position > 0 ifTrue: [
		pieces add: pending contents.
		pending := WriteStream on: (ByteArray new: 64) ]
]

{ #category : #accessing }
GtsV2LabellingBytes >> contents [
	self flush.
	^ pieces asArray
]

{ #category : #comparing }
GtsV2LabellingBytes class >> compare: left with: right [
	"Compare the concatenations of nonempty byte strings. Piece boundaries have no encoded meaning."
	| li ri lo ro |
	li := ri := lo := ro := 1.
	[ li <= left size and: [ ri <= right size ] ] whileTrue: [
		| a b common |
		a := left at: li.
		b := right at: ri.
		common := (a size - lo + 1) min: (b size - ro + 1).
		(a == b and: [ lo = ro ]) ifFalse: [
			0 to: common - 1 do: [ :offset |
				| x y |
				x := a at: lo + offset.
				y := b at: ro + offset.
				x = y ifFalse: [ ^ x < y ifTrue: [ -1 ] ifFalse: [ 1 ] ] ] ].
		lo := lo + common.
		ro := ro + common.
		lo > a size ifTrue: [ li := li + 1. lo := 1 ].
		ro > b size ifTrue: [ ri := ri + 1. ro := 1 ] ].
	li <= left size ifTrue: [ ^ 1 ].
	^ ri <= right size ifTrue: [ -1 ] ifFalse: [ 0 ]
]

{ #category : #hashing }
GtsV2LabellingBytes class >> digestOf: encodings [
	"The big-endian line count followed by the sorted encodings. Batch small fields for the native hasher."
	^ GtsBlake3 deriveWith: 'nested-refinement-labelling 1 lines' updatingWith: [ :update |
		| buffer used |
		buffer := ByteArray new: 65536.
		used := 8.
		buffer replaceFrom: 1 to: used with: (GtsV2LabellingOrder uint64: encodings size) startingAt: 1.
		encodings do: [ :pieces | pieces do: [ :bytes |
			used + bytes size > buffer size ifTrue: [
				used > 0 ifTrue: [ update value: buffer value: 1 value: used + 1 ].
				used := 0 ].
			bytes size >= buffer size
				ifTrue: [ update value: bytes value: 1 value: bytes size + 1 ]
				ifFalse: [
					buffer replaceFrom: used + 1 to: used + bytes size with: bytes startingAt: 1.
					used := used + bytes size ] ] ].
		used > 0 ifTrue: [ update value: buffer value: 1 value: used + 1 ] ]
]
