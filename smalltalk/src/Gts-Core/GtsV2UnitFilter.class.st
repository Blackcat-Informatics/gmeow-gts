"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2UnitFilter,
	#superclass : #Object,
	#instVars : [ 'seed', 'segmentLength', 'segmentCount', 'fingerprints' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2UnitFilter class >> seed: seed segmentLength: length segmentCount: count fingerprints: bytes [
	"A binary_fuse16_w11 filter (P5-23d) over the keys of one unit, from a payload whose grammar has been checked."
	^ self new setSeed: seed segmentLength: length segmentCount: count fingerprints: bytes
]

{ #category : #'instance creation' }
GtsV2UnitFilter class >> fromPayload: bytes [
	"The filter of a decoded string_index payload; the grammar of the payload must already have been checked."
	| record |
	record := GtsCborReader decode: bytes.
	^ self seed: record first segmentLength: (record at: 2) segmentCount: (record at: 3) fingerprints: (record at: 4)
]

{ #category : #keys }
GtsV2UnitFilter class >> mask [
	^ 16rFFFFFFFFFFFFFFFF
]

{ #category : #keys }
GtsV2UnitFilter class >> mix: x shifts: a with: b with: c multipliers: m with: n [
	| value |
	value := ((x bitXor: x >> a) * m) bitAnd: self mask.
	value := ((value bitXor: value >> b) * n) bitAnd: self mask.
	^ value bitXor: value >> c
]

{ #category : #keys }
GtsV2UnitFilter class >> rankOf: key [
	^ self mix: key shifts: 30 with: 27 with: 31 multipliers: 16rBF58476D1CE4E5B9 with: 16r94D049BB133111EB
]

{ #category : #keys }
GtsV2UnitFilter class >> gramIn: data at: start size: size [
	"The key of the gram of size bytes at the one-based start: (size << 48) OR big-endian(gram)."
	| value |
	value := 0.
	start to: start + size - 1 do: [ :index | value := (value << 8) bitOr: (data at: index) ].
	^ (size << 48) bitOr: value
]

{ #category : #keys }
GtsV2UnitFilter class >> unitKeys: data [
	"The distinct P5-23e keys of the bytes in ascending order: every overlapping three-byte gram and, for each complete 16-byte window, the least of its eleven six-byte grams by (rank, key)."
	| keys ranked |
	keys := Set new.
	1 to: data size - 2 do: [ :index | keys add: (self gramIn: data at: index size: 3) ].
	data size >= 16 ifTrue: [
		ranked := (1 to: data size - 5) collect: [ :index |
			| key |
			key := self gramIn: data at: index size: 6.
			{ self rankOf: key. key } ].
		1 to: data size - 15 do: [ :first |
			| least |
			least := ranked at: first.
			first + 1 to: first + 10 do: [ :index |
				| candidate |
				candidate := ranked at: index.
				(candidate first < least first or: [ candidate first = least first and: [ candidate second < least second ] ])
					ifTrue: [ least := candidate ] ].
			keys add: least second ] ].
	^ keys asSortedCollection asArray
]

{ #category : #keys }
GtsV2UnitFilter class >> probeCount: length [
	"The number of filter tests that a literal of the length needs."
	^ (length - 2 max: 0) + (length - 15 max: 0)
]

{ #category : #initialization }
GtsV2UnitFilter >> setSeed: aSeed segmentLength: length segmentCount: count fingerprints: bytes [
	seed := aSeed.
	segmentLength := length.
	segmentCount := count.
	fingerprints := bytes
]

{ #category : #testing }
GtsV2UnitFilter >> contains: key [
	"The P5-23d lookup of one key."
	| h i j k |
	h := self class
		mix: ((key + seed) bitAnd: self class mask) shifts: 33 with: 33 with: 33
		multipliers: 16rFF51AFD7ED558CCD with: 16rC4CEB9FE1A85EC53.
	i := (h * segmentCount * segmentLength) >> 64.
	j := (i + segmentLength) bitXor: ((h >> 18) bitAnd: segmentLength - 1).
	k := (i + (2 * segmentLength)) bitXor: (h bitAnd: segmentLength - 1).
	^ ((self slot: i) bitXor: ((self slot: j) bitXor: (self slot: k))) = ((h bitXor: h >> 32) bitAnd: 16rFFFF)
]

{ #category : #testing }
GtsV2UnitFilter >> containsAll: keys [
	^ keys allSatisfy: [ :key | self contains: key ]
]

{ #category : #private }
GtsV2UnitFilter >> slot: index [
	^ (fingerprints at: 2 * index + 1) + ((fingerprints at: 2 * index + 2) << 8)
]
