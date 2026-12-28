"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateImageTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #private }
GtsV2StateImageTest >> little: value [
	^ ((0 to: 7) collect: [ :index | (value bitShift: index * -8) bitAnd: 255 ]) asByteArray
]

{ #category : #private }
GtsV2StateImageTest >> uintSchemaKey: key high: high [
	^ GtsCborWriter encode: { { key. 'speed'. 'm/s'. 'uint'. 1. { 2. self little: 0 }. { 2. self little: high }. #(1) } }
]

{ #category : #private }
GtsV2StateImageTest >> layoutKey: key start: start [
	^ GtsCborWriter encode: { { key. start. 8. 8. #(1) } }
]

{ #category : #private }
GtsV2StateImageTest >> validate: image pages: pages schema: schema layout: layout [
	^ GtsV2StateImage
		validate: image pages: pages schema: schema layout: layout
		asset: [ :pin | self assert: false description: 'no asset expected'. nil ]
		objects: Set new maxElements: 16 debit: [ :resource :count | ]
]

{ #category : #tests }
GtsV2StateImageTest >> testValidRecordDecodesToItsValues [
	self
		assert: (GtsV2StateRecord decode: (GtsCborWriter encode: { 1. #[1 2]. 'ab'. { true. -3 } }))
		equals: { 1. #[1 2]. 'ab'. { true. -3 } }
]

{ #category : #tests }
GtsV2StateImageTest >> testRecordRefusesWhatP1ForbidsOrLeavesOpen [
	"Trailing data, a non-shortest head, a tag, a map, an indefinite array, an empty input and a non-array top level."
	#( #[129 1 0] #[129 24 1] #[129 193 1] #[161 1 1] #[159 255] #[] #[1] ) do: [ :raw |
		self should: [ GtsV2StateRecord decode: raw ] raise: GtsV2StateInvalid ]
]

{ #category : #tests }
GtsV2StateImageTest >> testPinParsesItsRecordAndRefusesAnUnknownAlgorithm [
	| pin |
	pin := GtsV2StatePin of: #[1 2 3].
	self assert: (GtsV2StatePin parse: pin record) equals: pin.
	self assert: pin length equals: 3.
	self should: [ GtsV2StatePin parse: { { 2. pin digest }. 3 } ] raise: GtsV2StateInvalid.
	self should: [ GtsV2StatePin parse: { { 1. pin digest }. 3. 4 } ] raise: GtsV2StateInvalid.
	self should: [ GtsV2StatePin parse: { { 1. #[1 2] }. 3 } ] raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateImageTest >> testValidImageValidatesAndDecodesItsField [
	| fields |
	fields := self
		validate: #[7] pages: #(1)
		schema: (self uintSchemaKey: 1 high: 255) layout: (self layoutKey: 1 start: 0).
	self assert: fields keys asArray equals: #(1).
	self assert: ((fields at: 1) decode: #[7] at: 0) equals: 7
]

{ #category : #tests }
GtsV2StateImageTest >> testImageRefusesAValueOutsideItsRange [
	self
		should: [ self validate: #[7] pages: #(1)
			schema: (self uintSchemaKey: 1 high: 5) layout: (self layoutKey: 1 start: 0) ]
		raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateImageTest >> testImageRefusesANonzeroUnusedBit [
	self
		should: [ self validate: #[7 1] pages: #(2)
			schema: (self uintSchemaKey: 1 high: 255) layout: (self layoutKey: 1 start: 0) ]
		raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateImageTest >> testImageRefusesOverlappingFields [
	| schema layout |
	schema := GtsCborWriter encode: {
		{ 1. 'a'. 'u'. 'uint'. 1. { 2. self little: 0 }. { 2. self little: 255 }. #(1) }.
		{ 2. 'b'. 'u'. 'uint'. 1. { 2. self little: 0 }. { 2. self little: 255 }. #(1) } }.
	layout := GtsCborWriter encode: { { 1. 0. 8. 8. #(1) }. { 2. 0. 8. 8. #(1) } }.
	self should: [ self validate: #[7] pages: #(1) schema: schema layout: layout ] raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateImageTest >> testImageRefusesAnUnknownFieldKind [
	| schema |
	schema := GtsCborWriter encode: { { 1. 'a'. 'u'. 'float'. 1. #(1). #(1). #(1) } }.
	self
		should: [ self validate: #[7] pages: #(1) schema: schema layout: (self layoutKey: 1 start: 0) ]
		raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateImageTest >> testImageRefusesASchemaEntryOfTheWrongFieldCount [
	| schema |
	schema := GtsCborWriter encode: { { 1. 'a'. 'u'. 'uint'. 1. #(1). #(1) } }.
	self
		should: [ self validate: #[7] pages: #(1) schema: schema layout: (self layoutKey: 1 start: 0) ]
		raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateImageTest >> testImageStopsAtTheFieldElementCapacity [
	self
		should: [ GtsV2StateImage
			validate: #[7] pages: #(1)
			schema: (self uintSchemaKey: 1 high: 255) layout: (self layoutKey: 1 start: 0)
			asset: [ :pin | #[] ] objects: Set new maxElements: 0 debit: [ :resource :count | ] ]
		raise: GtsV2StateCapacity
]

{ #category : #tests }
GtsV2StateImageTest >> testImageDistinguishesACeilingFromAnInvalidPageLength [
	"P12-2: a page of more than 65536 bytes, more than 4096 pages or more than 4096 fields is a capacity refusal; an empty page or no page is invalid."
	| validate entry |
	validate := [ :pages | self validate: #[7] pages: pages schema: (self uintSchemaKey: 1 high: 255) layout: (self layoutKey: 1 start: 0) ].
	self should: [ validate value: #(65537) ] raise: GtsV2StateCapacity.
	self should: [ validate value: (Array new: 4097 withAll: 1) ] raise: GtsV2StateCapacity.
	self should: [ validate value: #(0) ] raise: GtsV2StateInvalid.
	self should: [ validate value: #() ] raise: GtsV2StateInvalid.
	entry := (GtsV2StateRecord decode: (self uintSchemaKey: 1 high: 255)) first.
	self
		should: [ self validate: #[7] pages: #(1)
			schema: (GtsCborWriter encode: (Array new: 4097 withAll: entry)) layout: (self layoutKey: 1 start: 0) ]
		raise: GtsV2StateCapacity
]

{ #category : #private }
GtsV2StateImageTest >> assert: aBlock refuses: resource requested: requested [
	[ aBlock value. self assert: false description: 'expected a refused charge' ]
		on: GtsV2StateCapacity
		do: [ :refusal |
			self assert: refusal resource equals: resource.
			self assert: refusal requested equals: requested ]
]

{ #category : #tests }
GtsV2StateImageTest >> testListAboveItsCeilingIsRefusedBeforeItsEntries [
	"The entries are invalid, so an engine that reads one first answers invalid."
	| above exact pages |
	above := #[153 16 1] , (ByteArray new: 4097 withAll: 255).
	exact := #[153 16 0] , (ByteArray new: 4096 withAll: 255).
	pages := #[138 0 0 0 0 0 0 0].
	self assert: [ GtsV2StateRecord decodeFields: above ] refuses: 'fields' requested: 4097.
	self assert: [ GtsV2StateRecord decodeDefinition: pages , above ] refuses: 'pages' requested: 4097.
	self should: [ GtsV2StateRecord decodeFields: exact ] raise: GtsV2StateInvalid.
	self should: [ GtsV2StateRecord decodeDefinition: pages , exact ] raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateImageTest >> testRecordAboveOneMebibyteIsACapacity [
	| raw |
	raw := #[129 90 0 15 255 250] , (ByteArray new: 1048570).
	self assert: (GtsV2StateRecord decode: raw) size equals: 1.
	self assert: [ GtsV2StateRecord decode: raw , #[0] ] refuses: 'record_bytes' requested: 1048577
]
