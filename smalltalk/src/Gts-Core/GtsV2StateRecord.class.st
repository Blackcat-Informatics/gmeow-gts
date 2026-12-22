"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateRecord,
	#superclass : #Object,
	#instVars : [ 'bytes', 'walker', 'position' ],
	#category : #'Gts-Core'
}

{ #category : #decoding }
GtsV2StateRecord class >> decode: raw [
	"Admit a complete P1 record without accepting tags, maps, indefinite lengths, floats, null, a non-shortest head, invalid text, trailing data, or more than 32 levels of nesting. Answers the array of its values: integers, byte arrays, strings, booleans and arrays. Signals GtsV2StateInvalid otherwise, and GtsV2StateCapacity for more than 1 MiB."
	^ (self new setBytes: raw) readRecord
]

{ #category : #decoding }
GtsV2StateRecord class >> decodeDefinition: raw [
	"decode: for a state definition, whose member 8 lists its pages. Signals GtsV2StateCapacity for more than 4096 pages, before it reads any of them."
	^ (self new setBytes: raw) checkPages; readRecord
]

{ #category : #decoding }
GtsV2StateRecord class >> decodeFields: raw [
	"decode: for a schema or a layout, which is a list of fields. Signals GtsV2StateCapacity for more than 4096 fields, before it reads any of them."
	^ (self new setBytes: raw) checkFields; readRecord
]

{ #category : #validation }
GtsV2StateRecord class >> require: condition [
	condition == true ifFalse: [ GtsV2StateInvalid reason: 'invalid state record' ]
]

{ #category : #validation }
GtsV2StateRecord class >> number: value [
	^ self number: value max: 18446744073709551615
]

{ #category : #validation }
GtsV2StateRecord class >> number: value max: maximum [
	"An unsigned integer of at most maximum."
	self require: (value isInteger and: [ value >= 0 and: [ value <= maximum ] ]).
	^ value
]

{ #category : #validation }
GtsV2StateRecord class >> octets: value [
	^ self octets: value size: 32
]

{ #category : #validation }
GtsV2StateRecord class >> octets: value size: size [
	self require: ((value isKindOf: ByteArray) and: [ value size = size ]).
	^ value
]

{ #category : #validation }
GtsV2StateRecord class >> label: value [
	"A text of 1 to 255 bytes of UTF-8."
	self require: (value isString and: [ value isSymbol not and: [ value utf8Encoded size between: 1 and: 255 ] ]).
	^ value
]

{ #category : #validation }
GtsV2StateRecord class >> fields: value size: size [
	"The elements of an array of exactly size elements."
	self require: (value isArray and: [ value size = size ]).
	^ value
]

{ #category : #validation }
GtsV2StateRecord class >> optional: value [
	"The body of the present option { 2. body }, or nil for the absent option { 1 }."
	| pair |
	(value isArray and: [ value size = 1 and: [ value first = 1 ] ]) ifTrue: [ ^ nil ].
	pair := self fields: value size: 2.
	self require: pair first = 2.
	^ pair second
]

{ #category : #initialization }
GtsV2StateRecord >> setBytes: raw [
	GtsV2StateRecord require: ((raw isKindOf: ByteArray) and: [ raw notEmpty ]).
	GtsV2StateImage ceiling: 1048576 of: 'record_bytes' admits: raw size.
	bytes := raw.
	walker := GtsV2CborWalker on: raw.
	position := 1
]

{ #category : #decoding }
GtsV2StateRecord >> readRecord [
	| value |
	value := self readItemAtDepth: 1.
	GtsV2StateRecord require: (value isArray and: [ position = (bytes size + 1) ]).
	^ value
]

{ #category : #private }
GtsV2StateRecord >> checkFields [
	GtsV2StateImage ceiling: 4096 of: 'fields' admits: self listNow
]

{ #category : #private }
GtsV2StateRecord >> checkPages [
	"Judges the count of member 8 from its head and returns to the first byte."
	GtsV2StateRecord require: self listNow > 7.
	position := self headNow end.
	7 timesRepeat: [ self readItemAtDepth: 2 ].
	GtsV2StateImage ceiling: 4096 of: 'pages' admits: self listNow.
	position := 1
]

{ #category : #private }
GtsV2StateRecord >> listNow [
	"The entry count of the array at the position, which stays."
	| head |
	head := self headNow.
	GtsV2StateRecord require: head major = 4.
	^ head argument
]

{ #category : #private }
GtsV2StateRecord >> headNow [
	"The deterministic head at the position, with a definite length; any other head, and a torn or undelimitable one, is invalid."
	| head |
	head := [ walker headIfCompleteAt: position limit: bytes size + 1 ]
		on: GtsV2FramingError do: [ :refusal | nil ].
	GtsV2StateRecord require: (head notNil and: [ head isShortest and: [ head argument notNil ] ]).
	^ head
]

{ #category : #private }
GtsV2StateRecord >> takeBytes: count [
	| taken |
	GtsV2StateRecord require: position + count <= (bytes size + 1).
	taken := bytes copyFrom: position to: position + count - 1.
	position := position + count.
	^ taken
]

{ #category : #private }
GtsV2StateRecord >> readItemAtDepth: depth [
	| head major first values octets |
	first := position <= bytes size ifTrue: [ bytes at: position ] ifFalse: [ 0 ].
	head := self headNow.
	major := head major.
	position := head end.
	major = 0 ifTrue: [ ^ head argument ].
	major = 1 ifTrue: [ ^ -1 - head argument ].
	major = 2 ifTrue: [ ^ self takeBytes: head argument ].
	major = 3 ifTrue: [
		octets := self takeBytes: head argument.
		GtsV2StateRecord require: (GtsCborText isValidUtf8: octets from: 1 to: octets size + 1).
		^ octets utf8Decoded ].
	major = 4 ifTrue: [
		GtsV2StateRecord require: (depth <= 32 and: [ head argument <= (bytes size + 1 - position) ]).
		values := Array new: head argument.
		1 to: head argument do: [ :index | values at: index put: (self readItemAtDepth: depth + 1) ].
		^ values ].
	major = 7 ifTrue: [
		first = 244 ifTrue: [ ^ false ].
		first = 245 ifTrue: [ ^ true ] ].
	^ GtsV2StateRecord require: false
]
