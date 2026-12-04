"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalBlobs,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2CanonicalBlobs class >> packBytes [
	^ 1 bitShift: 24
]

{ #category : #units }
GtsV2CanonicalBlobs class >> unitDigest: data [
	^ GtsBlake3 deriveWith: 'gts2 unit' bytes: data
]

{ #category : #units }
GtsV2CanonicalBlobs class >> unitsOf: data [
	"{ digest. body } for each canonical chunk of the data."
	^ (GtsV2CanonicalChunker chunksOf: data) collect: [ :span |
		| part |
		part := data copyFrom: span first to: span second.
		{ self unitDigest: part. part } ]
]

{ #category : #units }
GtsV2CanonicalBlobs class >> entriesOf: units [
	^ GtsCborWriter encode: (units collect: [ :unit | { unit first. unit second size } ]) asArray
]

{ #category : #packs }
GtsV2CanonicalBlobs class >> packOf: members [
	"The pack frame { 13. content. payload } of members { kind. content. body } (P4 7)."
	| unitLength directory |
	unitLength := (members select: [ :member | member first <= 2 ]) inject: 0 into: [ :sum :member | sum + member third size ].
	directory := (members collect: [ :member | { member first. member second. member third size } ]) asArray.
	^ { 13. { members size. unitLength }. GtsCborWriter encode: { directory. (ByteArray streamContents: [ :stream |
		members do: [ :member | stream nextPutAll: member third ] ]) }.
		(members collect: [ :member | { member first. member second first } ]) asArray }
]

{ #category : #packs }
GtsV2CanonicalBlobs class >> packsOf: members [
	| frames batch used |
	frames := OrderedCollection new.
	batch := OrderedCollection new.
	used := 0.
	members do: [ :member |
		| length |
		length := member third size.
		(batch isNotEmpty and: [ used + length > self packBytes ]) ifTrue: [
			frames add: (self packOf: batch).
			batch := OrderedCollection new.
			used := 0 ].
		batch add: member.
		used := used + length ].
	batch isNotEmpty ifTrue: [ frames add: (self packOf: batch) ].
	^ frames
]

{ #category : #values }
GtsV2CanonicalBlobs class >> valueFramesOf: octets [
	"The packs of the canonical value region (P4 7): the distinct value octets by their digest, each after the chunks it needs."
	| values emitted members |
	values := (octets asSet asArray collect: [ :data | { self unitDigest: data. data } ])
		sort: [ :left :right | (GtsCose compareBytes: left first with: right first) <= 0 ].
	emitted := Set new.
	members := OrderedCollection new.
	values do: [ :value |
		| units |
		units := self unitsOf: value second.
		units do: [ :unit |
			(emitted includes: unit first) ifFalse: [
				emitted add: unit first.
				members add: { 1. { unit first }. unit second } ] ].
		members add: { 4. { value first. value second size. units size }. (self entriesOf: units) } ].
	^ self packsOf: members
]

{ #category : #blobs }
GtsV2CanonicalBlobs class >> blobFramesOf: entries verified: bytesByName [
	"The packs and external frames of the canonical blob region. entries are { present. name { algorithm. digest }. length. media types } sorted by the encoding of the name; bytesByName maps a present name to its bytes."
	| plans members emitted single frames |
	plans := entries collect: [ :entry |
		| media units |
		media := entry fourth isEmpty ifTrue: [ { { 1 } } ] ifFalse: [ entry fourth collect: [ :text | { 2. text } ] ].
		units := #().
		entry first ifTrue: [
			| data |
			data := bytesByName at: entry second ifAbsent: [
				GtsArchiveError signal: 'canonical blob region requires bytes for every present blob' ].
			units := self unitsOf: data.
			units isEmpty ifTrue: [ units := { { entry second second. data } } ] ].
		{ entry. units. media } ].
	single := Dictionary new.
	plans do: [ :plan |
		(plan first first and: [ plan second size = 1 ]) ifTrue: [ single at: plan first second second put: plan third first ] ].
	emitted := Set new.
	members := OrderedCollection new.
	plans do: [ :plan |
		plan first first ifTrue: [
			plan second do: [ :unit |
				(emitted includes: unit first) ifFalse: [
					emitted add: unit first.
					single at: unit first
						ifPresent: [ :media | members add: { 2. { unit first. media }. unit second } ]
						ifAbsent: [ members add: { 1. { unit first }. unit second } ] ] ].
			plan second size > 1 ifTrue: [
				members add: { 3. { plan first second second. plan first third. plan third first. plan second size }. (self entriesOf: plan second) } ] ] ].
	frames := OrderedCollection withAll: (self packsOf: members).
	plans do: [ :plan |
		(plan first first ifTrue: [ plan third allButFirst ] ifFalse: [ plan third ]) do: [ :option |
			frames add: { 12. { plan first second. plan first third. option }. #[] } ] ].
	^ frames
]
