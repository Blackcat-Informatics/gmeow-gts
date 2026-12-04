"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2Aes256,
	#superclass : #Object,
	#instVars : [ 'roundKeys' ],
	#classVars : [ 'Mul2', 'Mul3', 'SBox' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2Aes256 class >> key: aByteArray [
	aByteArray size = 32 ifFalse: [ GtsCryptoError signal: 'an AES-256 key is 32 bytes' ].
	^ self new initializeKey: aByteArray asByteArray
]

{ #category : #tables }
GtsV2Aes256 class >> sbox [
	^ SBox ifNil: [ self buildTables. SBox ]
]

{ #category : #tables }
GtsV2Aes256 class >> mul2 [
	^ Mul2 ifNil: [ self buildTables. Mul2 ]
]

{ #category : #tables }
GtsV2Aes256 class >> mul3 [
	^ Mul3 ifNil: [ self buildTables. Mul3 ]
]

{ #category : #tables }
GtsV2Aes256 class >> buildTables [
	"The S-box of FIPS 197 section 5.1.1: the multiplicative inverse in GF(2^8) then the affine map."
	| sbox p q xtime rotated |
	sbox := ByteArray new: 256.
	xtime := [ :value | ((value bitShift: 1) bitXor: ((value bitAnd: 16r80) = 0 ifTrue: [ 0 ] ifFalse: [ 16r11B ])) bitAnd: 16rFF ].
	rotated := [ :value :count | ((value bitShift: count) bitOr: (value bitShift: count - 8)) bitAnd: 16rFF ].
	p := 1.
	q := 1.
	[ p := (p bitXor: (xtime value: p)) bitAnd: 16rFF.
	q := q bitXor: (q bitShift: 1).
	q := q bitXor: (q bitShift: 2).
	q := q bitXor: (q bitShift: 4).
	q := (q bitXor: ((q bitAnd: 16r80) = 0 ifTrue: [ 0 ] ifFalse: [ 16r09 ])) bitAnd: 16rFF.
	sbox at: p + 1 put: (((q bitXor: (rotated value: q value: 1)) bitXor: ((rotated value: q value: 2) bitXor: ((rotated value: q value: 3) bitXor: (rotated value: q value: 4)))) bitXor: 16r63).
	p = 1 ] whileFalse.
	sbox at: 1 put: 16r63.
	SBox := sbox.
	Mul2 := ByteArray new: 256.
	Mul3 := ByteArray new: 256.
	0 to: 255 do: [ :value |
		Mul2 at: value + 1 put: (xtime value: value).
		Mul3 at: value + 1 put: ((xtime value: value) bitXor: value) ]
]

{ #category : #initialization }
GtsV2Aes256 >> initializeKey: key [
	| sbox words temp round |
	sbox := self class sbox.
	words := ByteArray new: 240.
	words replaceFrom: 1 to: 32 with: key startingAt: 1.
	temp := ByteArray new: 4.
	8 to: 59 do: [ :index |
		temp replaceFrom: 1 to: 4 with: words startingAt: (index - 1) * 4 + 1.
		index \\ 8 = 0
			ifTrue: [
				temp := ByteArray
					with: ((sbox at: (temp at: 2) + 1) bitXor: (self rcon: index // 8))
					with: (sbox at: (temp at: 3) + 1)
					with: (sbox at: (temp at: 4) + 1)
					with: (sbox at: (temp at: 1) + 1) ]
			ifFalse: [
				index \\ 8 = 4 ifTrue: [
					temp := temp collect: [ :byte | sbox at: byte + 1 ] ] ].
		1 to: 4 do: [ :offset |
			words at: index * 4 + offset put: ((words at: (index - 8) * 4 + offset) bitXor: (temp at: offset)) ] ].
	roundKeys := words.
	round := nil.
	^ self
]

{ #category : #initialization }
GtsV2Aes256 >> rcon: round [
	| value |
	value := 1.
	round - 1 timesRepeat: [ value := (value bitShift: 1) bitXor: (value >= 16r80 ifTrue: [ 16r11B ] ifFalse: [ 0 ]) ].
	^ value bitAnd: 16rFF
]

{ #category : #encrypting }
GtsV2Aes256 >> encryptBlock: block [
	"FIPS 197 section 5.1 on a 16-byte block."
	| state next sbox mul2 mul3 a0 a1 a2 a3 b0 b1 b2 b3 |
	block size = 16 ifFalse: [ GtsCryptoError signal: 'an AES block is 16 bytes' ].
	sbox := self class sbox.
	mul2 := self class mul2.
	mul3 := self class mul3.
	state := ByteArray new: 16.
	1 to: 16 do: [ :index | state at: index put: ((block at: index) bitXor: (roundKeys at: index)) ].
	next := ByteArray new: 16.
	1 to: 13 do: [ :round |
		"SubBytes and ShiftRows: next[r + 4c] = S(state[r + 4((c + r) mod 4)])"
		0 to: 3 do: [ :column |
			0 to: 3 do: [ :row |
				next at: row + (4 * column) + 1 put: (sbox at: (state at: row + (4 * ((column + row) \\ 4)) + 1) + 1) ] ].
		"MixColumns and AddRoundKey"
		0 to: 3 do: [ :column |
			a0 := next at: 4 * column + 1.
			a1 := next at: 4 * column + 2.
			a2 := next at: 4 * column + 3.
			a3 := next at: 4 * column + 4.
			b0 := (((mul2 at: a0 + 1) bitXor: (mul3 at: a1 + 1)) bitXor: a2) bitXor: a3.
			b1 := ((a0 bitXor: (mul2 at: a1 + 1)) bitXor: (mul3 at: a2 + 1)) bitXor: a3.
			b2 := ((a0 bitXor: a1) bitXor: (mul2 at: a2 + 1)) bitXor: (mul3 at: a3 + 1).
			b3 := (((mul3 at: a0 + 1) bitXor: a1) bitXor: a2) bitXor: (mul2 at: a3 + 1).
			state at: 4 * column + 1 put: (b0 bitXor: (roundKeys at: round * 16 + (4 * column) + 1)).
			state at: 4 * column + 2 put: (b1 bitXor: (roundKeys at: round * 16 + (4 * column) + 2)).
			state at: 4 * column + 3 put: (b2 bitXor: (roundKeys at: round * 16 + (4 * column) + 3)).
			state at: 4 * column + 4 put: (b3 bitXor: (roundKeys at: round * 16 + (4 * column) + 4)) ] ].
	0 to: 3 do: [ :column |
		0 to: 3 do: [ :row |
			next at: row + (4 * column) + 1 put: ((sbox at: (state at: row + (4 * ((column + row) \\ 4)) + 1) + 1) bitXor: (roundKeys at: 14 * 16 + row + (4 * column) + 1)) ] ].
	^ next
]
