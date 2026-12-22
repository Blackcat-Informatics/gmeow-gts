"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateField,
	#superclass : #Object,
	#instVars : [ 'kind', 'count', 'start', 'width', 'stride', 'presence', 'low', 'high', 'codes' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateField class >> schema: schema layout: layout asset: asset [
	"Answer the association key -> field of one schema entry and its layout entry. asset is a block that answers the body of a GtsV2StatePin. Signals GtsV2StateInvalid for any contradiction of the two records."
	| entry place key kindName lower upper dictionary names last pairs codeSet signed bound field |
	entry := GtsV2StateRecord fields: schema size: 8.
	place := GtsV2StateRecord fields: layout size: 5.
	key := GtsV2StateRecord number: (entry at: 1).
	GtsV2StateRecord require: (key = (GtsV2StateRecord number: (place at: 1)) and: [ key > 0 and: [ (GtsV2StateRecord number: (entry at: 5)) > 0 ] ]).
	GtsV2StateRecord label: (entry at: 2).
	GtsV2StateRecord label: (entry at: 3).
	field := self new.
	field setCount: (entry at: 5) start: (GtsV2StateRecord number: (place at: 2))
		width: (GtsV2StateRecord number: (place at: 3)) stride: (GtsV2StateRecord number: (place at: 4)).
	GtsV2StateRecord require: (field stride >= field width and: [ field width > 0 ]).
	field setPresence: (GtsV2StateRecord optional: (place at: 5)).
	field presence ifNotNil: [ :bit | GtsV2StateRecord number: bit ].
	lower := GtsV2StateRecord optional: (entry at: 6).
	upper := GtsV2StateRecord optional: (entry at: 7).
	dictionary := GtsV2StateRecord optional: (entry at: 8).
	kindName := entry at: 4.
	GtsV2StateRecord require: kindName isString.
	(kindName = 'object' or: [ kindName = 'bytes' ]) ifTrue: [
		GtsV2StateRecord require: (lower isNil and: [ upper isNil and: [ dictionary isNil ] ]).
		GtsV2StateRecord require: (field start \\ 8 = 0 and: [ field width \\ 8 = 0
			and: [ field count = 1 or: [ field stride \\ 8 = 0 ] ] ]).
		GtsV2StateRecord require: (kindName = 'object'
			ifTrue: [ field width = 256 ]
			ifFalse: [ field width <= (65536 * 8) ]).
		field setKind: kindName asSymbol low: 0 high: 0 codes: Set new.
		^ key -> field ].
	GtsV2StateRecord require: ((kindName = 'int' or: [ kindName = 'uint' or: [ kindName = 'enum' ] ]) and: [ field width <= 64 ]).
	signed := kindName = 'int'.
	lower := self little: (GtsV2StateRecord octets: lower size: 8) signed: signed.
	upper := self little: (GtsV2StateRecord octets: upper size: 8) signed: signed.
	bound := 1 bitShift: field width - (signed ifTrue: [ 1 ] ifFalse: [ 0 ]).
	GtsV2StateRecord require: ((signed ifTrue: [ bound negated ] ifFalse: [ 0 ]) <= lower and: [ lower <= upper and: [ upper < bound ] ]).
	codeSet := Set new.
	kindName = 'enum'
		ifTrue: [
			GtsV2StateRecord require: dictionary notNil.
			pairs := GtsV2StateRecord decode: (asset value: (GtsV2StatePin parse: dictionary)).
			names := Set new.
			last := -1.
			pairs do: [ :each | | pair code text |
				pair := GtsV2StateRecord fields: each size: 2.
				code := GtsV2StateRecord number: pair first.
				text := GtsV2StateRecord label: pair second.
				GtsV2StateRecord require: (last < code and: [ lower <= code and: [ code <= upper ] ]).
				GtsV2StateRecord require: (names includes: text) not.
				last := code.
				names add: text.
				codeSet add: code ].
			GtsV2StateRecord require: codeSet notEmpty ]
		ifFalse: [ GtsV2StateRecord require: dictionary isNil ].
	field setKind: kindName asSymbol low: lower high: upper codes: codeSet.
	^ key -> field
]

{ #category : #private }
GtsV2StateField class >> little: octets signed: signed [
	| value |
	value := 0.
	octets reverseDo: [ :byte | value := (value bitShift: 8) + byte ].
	^ (signed and: [ value >= (1 bitShift: 63) ]) ifTrue: [ value - (1 bitShift: 64) ] ifFalse: [ value ]
]

{ #category : #initialization }
GtsV2StateField >> setCount: elements start: first width: bits stride: distance [
	count := elements.
	start := first.
	width := bits.
	stride := distance
]

{ #category : #initialization }
GtsV2StateField >> setPresence: bit [
	presence := bit
]

{ #category : #initialization }
GtsV2StateField >> setKind: aSymbol low: lower high: upper codes: aSet [
	kind := aSymbol.
	low := lower.
	high := upper.
	codes := aSet
]

{ #category : #accessing }
GtsV2StateField >> kind [
	"One of #bytes, #object, #int, #uint and #enum."
	^ kind
]

{ #category : #accessing }
GtsV2StateField >> count [
	^ count
]

{ #category : #accessing }
GtsV2StateField >> start [
	"The bit offset of the first element."
	^ start
]

{ #category : #accessing }
GtsV2StateField >> width [
	"The width of an element in bits."
	^ width
]

{ #category : #accessing }
GtsV2StateField >> stride [
	"The distance between elements in bits."
	^ stride
]

{ #category : #accessing }
GtsV2StateField >> presence [
	"The bit offset of the presence bit of the first element, or nil when elements carry no presence."
	^ presence
]

{ #category : #accessing }
GtsV2StateField >> address: index [
	"The bit offset of element index (zero-based); signals GtsV2StateInvalid outside the field."
	GtsV2StateRecord require: (index isInteger and: [ index >= 0 and: [ index < count ] ]).
	^ start + (index * stride)
]

{ #category : #accessing }
GtsV2StateField >> lastBit [
	"The bit offset of the last value bit of the last element. Signals GtsV2StateOverflow when a product or sum that places the values or the presence bits leaves the unsigned 64-bit range (P12 section 1)."
	presence ifNotNil: [ :bit | GtsV2StateOverflow check: bit + count - 1 ].
	^ GtsV2StateOverflow check:
		(GtsV2StateOverflow check: start + (GtsV2StateOverflow check: (count - 1) * stride)) + width - 1
]

{ #category : #decoding }
GtsV2StateField >> decode: image at: index [
	"The element index of image: nil for an absent element, a ByteArray for bytes and object, an integer otherwise. Signals GtsV2StateInvalid when the element lies outside the image, an absent element is not zero, or a present value is outside the permitted range or the codes."
	| first shift raw value bit held |
	first := self address: index.
	shift := first \\ 8.
	GtsV2StateRecord require: (first + width + 7) // 8 <= image size.
	raw := image copyFrom: first // 8 + 1 to: (first + width + 7) // 8.
	(kind = #bytes or: [ kind = #object ])
		ifTrue: [ value := raw ]
		ifFalse: [
			value := 0.
			raw reverseDo: [ :byte | value := (value bitShift: 8) + byte ].
			value := (value bitShift: shift negated) bitAnd: (1 bitShift: width) - 1.
			(kind = #int and: [ (value bitShift: (width - 1) negated) ~= 0 ])
				ifTrue: [ value := value - (1 bitShift: width) ] ].
	presence ifNotNil: [
		bit := presence + index.
		GtsV2StateRecord require: bit // 8 < image size.
		held := image at: bit // 8 + 1.
		(held bitAnd: (1 bitShift: bit \\ 8)) = 0 ifTrue: [
			GtsV2StateRecord require: (value isInteger ifTrue: [ value = 0 ] ifFalse: [ value allSatisfy: [ :byte | byte = 0 ] ]).
			^ nil ] ].
	value isInteger ifTrue: [
		GtsV2StateRecord require: (low <= value and: [ value <= high ]).
		kind = #enum ifTrue: [ GtsV2StateRecord require: (codes includes: value) ] ].
	^ value
]
