"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2Polyval,
	#superclass : #Object,
	#instVars : [ 'tables', 'state' ],
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2Polyval class >> reduction [
	"x^128 + x^127 + x^126 + x^121 + 1 (RFC 8452 section 3)"
	^ (1 bitShift: 128) + (1 bitShift: 127) + (1 bitShift: 126) + (1 bitShift: 121) + 1
]

{ #category : #'instance creation' }
GtsV2Polyval class >> key: hashKey [
	"hashKey is the 16-byte POLYVAL key H."
	hashKey size = 16 ifFalse: [ GtsCryptoError signal: 'a POLYVAL key is 16 bytes' ].
	^ self new initializeKey: hashKey
]

{ #category : #converting }
GtsV2Polyval class >> integerOf: block [
	"A 16-byte block as the little-endian polynomial of RFC 8452 section 3."
	| value |
	value := 0.
	16 to: 1 by: -1 do: [ :index | value := (value bitShift: 8) + (block at: index) ].
	^ value
]

{ #category : #converting }
GtsV2Polyval class >> bytesOf: value [
	| out |
	out := ByteArray new: 16.
	1 to: 16 do: [ :index | out at: index put: ((value bitShift: (index - 1) * -8) bitAnd: 16rFF) ].
	^ out
]

{ #category : #computing }
GtsV2Polyval class >> hash: hashKey blocks: data [
	"POLYVAL(H, X_1 ... X_n) of whole 16-byte blocks."
	| polyval |
	polyval := self key: hashKey.
	1 to: data size by: 16 do: [ :index | polyval addBlock: (data copyFrom: index to: index + 15) ].
	^ polyval digest
]

{ #category : #initialization }
GtsV2Polyval >> initializeKey: hashKey [
	"dot(a, H) = a * H * x^-128: with H_i = H * x^(i - 128), it is the sum of H_i over the set bits i of a. Sixteen-entry tables per nibble turn it into 32 lookups."
	| reduction power index |
	reduction := self class reduction.
	power := self class integerOf: hashKey.
	128 timesRepeat: [
		power := (power bitAnd: 1) = 1
			ifTrue: [ (power bitXor: reduction) bitShift: -1 ]
			ifFalse: [ power bitShift: -1 ] ].
	tables := Array new: 32.
	index := 0.
	0 to: 31 do: [ :nibble |
		| table multiples |
		table := Array new: 16.
		table at: 1 put: 0.
		multiples := Array new: 4.
		1 to: 4 do: [ :bit |
			multiples at: bit put: power.
			power := power bitShift: 1.
			(power bitAnd: (1 bitShift: 128)) = 0 ifFalse: [ power := power bitXor: reduction ] ].
		1 to: 15 do: [ :value |
			| low |
			low := (value bitAnd: value negated) highBit.
			table at: value + 1 put: ((table at: (value bitAnd: value - 1) + 1) bitXor: (multiples at: low)) ].
		tables at: nibble + 1 put: table ].
	state := 0.
	^ self
]

{ #category : #computing }
GtsV2Polyval >> addBlock: block [
	| value product |
	value := state bitXor: (self class integerOf: block).
	product := 0.
	1 to: 32 do: [ :nibble |
		product := product bitXor: ((tables at: nibble) at: ((value bitShift: (nibble - 1) * -4) bitAnd: 15) + 1) ].
	state := product
]

{ #category : #computing }
GtsV2Polyval >> digest [
	^ self class bytesOf: state
]
