"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateImage,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #validation }
GtsV2StateImage class >> validate: image pages: pages schema: schema layout: layout asset: asset objects: objects maxElements: maxElements debit: debit [
	"Validate page boundaries, field values, presence and every unused bit of image, a ByteArray. pages is the array of page sizes in bytes, schema and layout are encoded P1 records, asset is a block from a GtsV2StatePin to a body, objects is the set of object names that exist, and debit is a block of a resource name and a count that is evaluated for each charge. Answers a Dictionary from field key to GtsV2StateField. Signals GtsV2StateInvalid for any contradiction of the image, the schema or the placement and GtsV2StateCapacity when more than maxElements field elements are declared."
	| limits total definitions locations used result last remaining end entry key field requested |
	GtsV2StateRecord require: (pages isArray and: [ pages notEmpty ]).
	self ceiling: 4096 of: 'pages' admits: pages size.
	total := 0.
	limits := pages collect: [ :pageSize |
		GtsV2StateRecord require: (GtsV2StateRecord number: pageSize) > 0.
		self ceiling: 65536 of: 'page_bytes' admits: pageSize.
		total := total + pageSize.
		8 * total ].
	self ceiling: 268435456 of: 'image_bytes' admits: total.
	GtsV2StateRecord require: image size = total.
	definitions := GtsV2StateRecord decode: schema.
	locations := GtsV2StateRecord decode: layout.
	self ceiling: 4096 of: 'fields' admits: (definitions size max: locations size).
	GtsV2StateRecord require: (definitions notEmpty and: [ definitions size = locations size ]).
	debit value: 'fields' value: definitions size.
	used := ByteArray new: image size.
	result := Dictionary new.
	last := 0.
	remaining := maxElements.
	end := limits last.
	definitions with: locations do: [ :spec :location |
		entry := GtsV2StateField schema: spec layout: location asset: asset.
		key := entry key.
		field := entry value.
		GtsV2StateRecord require: key > last.
		last := key.
		GtsV2StateRecord require: field lastBit < end.
		debit value: 'field_elements' value: field count.
		remaining < field count ifTrue: [
			requested := maxElements - remaining + field count.
			^ (GtsV2StateCapacity resource: 'field_elements' requested: requested) signal ].
		remaining := remaining - field count.
		field presence ifNotNil: [ :bit | self occupy: used from: bit to: bit + field count ].
		0 to: field count - 1 do: [ :index | | first finish value |
			first := field address: index.
			finish := first + field width.
			GtsV2StateRecord require: finish <= (self limitOf: first in: limits).
			self occupy: used from: first to: finish.
			value := field decode: image at: index.
			(value notNil and: [ field kind = #object ])
				ifTrue: [ GtsV2StateRecord require: (objects includes: value) ] ].
		result at: key put: field ].
	1 to: image size do: [ :index |
		GtsV2StateRecord require: ((image at: index) bitAnd: ((used at: index) bitXor: 255)) = 0 ].
	^ result
]

{ #category : #private }
GtsV2StateImage class >> ceiling: maximum of: resource admits: count [
	"Signals GtsV2StateCapacity when count exceeds a ceiling of P12 section 1."
	count > maximum ifTrue: [ ^ (GtsV2StateCapacity resource: resource requested: count) signal ]
]

{ #category : #private }
GtsV2StateImage class >> limitOf: bit in: limits [
	"The end, in bits, of the page that holds bit; signals GtsV2StateInvalid beyond the last page."
	| lowest highest middle |
	lowest := 1.
	highest := limits size + 1.
	[ lowest < highest ] whileTrue: [
		middle := (lowest + highest) // 2.
		(limits at: middle) <= bit ifTrue: [ lowest := middle + 1 ] ifFalse: [ highest := middle ] ].
	GtsV2StateRecord require: lowest <= limits size.
	^ limits at: lowest
]

{ #category : #private }
GtsV2StateImage class >> occupy: used from: first to: end [
	"Mark the bits first to end - 1 as occupied; signals GtsV2StateInvalid when one was occupied before."
	| lowBit highBit mask |
	GtsV2StateRecord require: (first < end and: [ end <= (used size * 8) ]).
	(first // 8) to: (end + 7) // 8 - 1 do: [ :byte |
		lowBit := (first - (byte * 8)) max: 0.
		highBit := (end - (byte * 8)) min: 8.
		mask := (1 bitShift: highBit) - (1 bitShift: lowBit).
		GtsV2StateRecord require: ((used at: byte + 1) bitAnd: mask) = 0.
		used at: byte + 1 put: ((used at: byte + 1) bitOr: mask) ]
]
