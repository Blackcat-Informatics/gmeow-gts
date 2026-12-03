"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalWire,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #parsing }
GtsV2CanonicalWire class >> spansOf: bytes from: start to: finish [
	"The byte ranges { first. last } (1-based, inclusive) of the elements of the array item at start, or nil when the item is not an array that ends at finish."
	| walker head at spans |
	walker := GtsV2CborWalker on: bytes.
	spans := OrderedCollection new.
	[
		head := walker headAt: start limit: finish + 1.
		head major = 4 ifFalse: [ ^ nil ].
		at := head end.
		head argument timesRepeat: [
			| end |
			end := walker itemEndAt: at limit: finish + 1.
			spans add: { at. end - 1 }.
			at := end ].
		at = (finish + 1) ifFalse: [ ^ nil ] ]
		on: GtsV2FramingError do: [ :error | ^ nil ].
	^ spans
]

{ #category : #parsing }
GtsV2CanonicalWire class >> childrenOf: payload count: count [
	"The encoded elements of an array payload of count elements, or an empty array."
	| spans |
	payload isEmpty ifTrue: [ ^ #() ].
	spans := self spansOf: payload from: 1 to: payload size.
	(spans isNil or: [ spans size ~= count ]) ifTrue: [ ^ #() ].
	^ (spans collect: [ :span | payload copyFrom: span first to: span second ]) asArray
]
