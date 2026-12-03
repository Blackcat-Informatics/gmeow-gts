"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalStorage,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #compression }
GtsV2CanonicalStorage class >> referenceCompress: payload [
	"The output of the reference encoder of P7 4.4: zstd at level 12 with window log 26."
	| library context bound output size |
	library := GtsV2CanonicalZstdLibrary uniqueInstance.
	context := library createContext.
	[
		library setParameter: 100 value: 12 on: context.
		library setParameter: 101 value: 26 on: context.
		bound := library compressBoundFor: payload size.
		output := ByteArray new: bound.
		size := library compress2: context into: output capacity: bound from: payload asByteArray length: payload size.
		GtsZstd ensureOk: size ] ensure: [ library freeContext: context ].
	^ output copyFrom: 1 to: size
]

{ #category : #compression }
GtsV2CanonicalStorage class >> headerFor: length [
	"The sole compressed frame header assigned to a decoded length."
	| magic |
	magic := #[16r28 16rB5 16r2F 16rFD].
	length <= 255 ifTrue: [ ^ magic , (ByteArray with: 16r20 with: length) ].
	length <= 65791 ifTrue: [ ^ magic , (ByteArray with: 16r60) , ((length - 256) asByteArrayOfSize: 2) reversed ].
	length <= (1 bitShift: 26) ifTrue: [ ^ magic , (ByteArray with: 16rA0) , (length asByteArrayOfSize: 4) reversed ].
	length < 4294967295 ifTrue: [ ^ magic , (ByteArray with: 16r80 with: 16r80) , (length asByteArrayOfSize: 4) reversed ].
	^ magic , (ByteArray with: 16rC0 with: 16r80) , (length asByteArrayOfSize: 8) reversed
]

{ #category : #compression }
GtsV2CanonicalStorage class >> compressed: payload [
	"The compressed payload when the prescribed header and a saving of more than 16 bytes hold, else nil."
	| encoded header |
	payload size < 64 ifTrue: [ ^ nil ].
	encoded := self referenceCompress: payload.
	header := self headerFor: payload size.
	^ (encoded size + 16 < payload size and: [ (encoded first: header size) = header ]) ifTrue: [ encoded ]
]

{ #category : #encoding }
GtsV2CanonicalStorage class >> storedCheck: compressed [
	^ (GtsBlake3 deriveWith: 'gts2 stored' prefix: #[16r81 1] bytes: compressed from: 1 to: compressed size + 1) first: 16
]

{ #category : #encoding }
GtsV2CanonicalStorage class >> frameFor: identity decoded: decoded identifier: identifier signatures: signatures [
	"The canonical stored form of one frame: the head, the identity fields as stored, the storage choice of P7 4.2, the payload, the identifier and the signatures."
	| compressed |
	compressed := self compressed: decoded.
	^ ByteArray streamContents: [ :stream |
		stream nextPutAll: #[16r8B 2]; nextPutAll: identity.
		compressed
			ifNil: [ stream nextPutAll: #[16r81 1]; nextPutAll: (GtsCborWriter encode: decoded) ]
			ifNotNil: [
				stream nextPutAll: (GtsCborWriter encode: { 2. 1. (self storedCheck: compressed) });
					nextPutAll: (GtsCborWriter encode: compressed) ].
		stream nextPutAll: (GtsCborWriter encode: identifier); nextPutAll: signatures ]
]

{ #category : #parity }
GtsV2CanonicalStorage class >> placeParity: items opener: opener closing: closingIndex [
	"The stored items with the parity frames of P5 geometry 1 placed after every 2^22 bytes and after the closing index. items are { bytes. identifier } of the segment, header first; answers { stored items as bytes. position of the index among them or nil }."
	| result pending first indexPosition shortWritten codec span |
	codec := GtsV2ParityCodec new.
	span := GtsV2CanonicalStructure spanLength.
	result := OrderedCollection with: items first first.
	pending := (ByteArray new: 0) writeStream.
	pending nextPutAll: items first first.
	first := 0.
	indexPosition := nil.
	shortWritten := false.
	2 to: items size do: [ :at |
		| item offset |
		item := items at: at.
		(at - 1) = closingIndex ifTrue: [ indexPosition := result size ].
		result add: item first.
		shortWritten ifFalse: [
			offset := 1.
			[ offset <= item first size ] whileTrue: [
				| take |
				take := (item first size - offset + 1) min: span - pending position.
				pending next: take putAll: item first startingAt: offset.
				offset := offset + take.
				pending position = span ifTrue: [
					result add: (self spanFrame: pending contents first: first opener: opener anchor: item second codec: codec).
					first := first + span.
					pending := (ByteArray new: 0) writeStream ] ].
			((at - 1) = closingIndex and: [ pending position > 0 ]) ifTrue: [
				result add: (self spanFrame: pending contents first: first opener: opener anchor: item second codec: codec).
				pending := (ByteArray new: 0) writeStream.
				shortWritten := true ] ] ].
	^ { result asArray. indexPosition }
]

{ #category : #parity }
GtsV2CanonicalStorage class >> spanFrame: span first: first opener: opener anchor: anchor codec: codec [
	"The parity frame over a span of stored bytes (P5)."
	| length size data parity depth dataDigests parityDigests table content payload identity identifier |
	length := span size.
	size := 64 max: (4096 min: (1 bitShift: ((length - 1) // 64) highBit)).
	data := (1 to: length by: size) collect: [ :start |
		| shard |
		shard := ByteArray new: size.
		shard replaceFrom: 1 to: ((start + size - 1) min: length) - start + 1 with: span startingAt: start.
		shard ].
	depth := (data size + 63) // 64.
	parity := OrderedCollection new.
	1 to: depth do: [ :stripe |
		| columns |
		columns := (stripe to: data size by: depth) collect: [ :index | data at: index ].
		1 to: 4 do: [ :row | parity add: (codec accumulate: columns row: row into: (ByteArray new: size)) ] ].
	dataDigests := data collect: [ :shard | (GtsBlake3 deriveWith: 'gts2 shard' bytes: shard) first: 16 ].
	parityDigests := parity collect: [ :shard | (GtsBlake3 deriveWith: 'gts2 shard' bytes: shard) first: 16 ].
	table := GtsBlake3 deriveWith: 'gts2 parity table' bytes: (GtsCborWriter encode: { opener. dataDigests asArray. parityDigests asArray }).
	content := { 1. first. first + length. anchor. table }.
	payload := GtsCborWriter encode: { dataDigests asArray. parityDigests asArray. (ByteArray streamContents: [ :stream | parity do: [ :shard | stream nextPutAll: shard ] ]) }.
	identity := ByteArray streamContents: [ :stream |
		{ 16. false. true. content. payload size. (GtsBlake3 deriveWith: 'gts2 payload' bytes: payload) } do: [ :field | GtsCborWriter write: field on: stream ] ].
	identifier := GtsBlake3 deriveWith: 'gts2 frame' prefix: #[135 88 32], anchor bytes: identity from: 1 to: identity size + 1.
	^ ByteArray streamContents: [ :stream |
		stream nextPutAll: #[16r8B 2]; nextPutAll: identity; nextPutAll: #[16r81 1];
			nextPutAll: (GtsCborWriter encode: payload); nextPutAll: (GtsCborWriter encode: identifier); nextPutAll: #[16r80] ]
]
