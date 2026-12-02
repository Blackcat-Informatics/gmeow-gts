"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2FramePayload,
	#superclass : #Object,
	#instVars : [ 'decodedLength', 'digest', 'storage', 'stored', 'bodyStart', 'contentSize', 'signaturesSize' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2FramePayload class >> length: length digest: digest storage: storage stored: stored bodyStart: bodyStart contentSize: contentSize signaturesSize: signaturesSize [
	^ self new initializeLength: length digest: digest storage: storage stored: stored bodyStart: bodyStart contentSize: contentSize signaturesSize: signaturesSize
]

{ #category : #initialization }
GtsV2FramePayload >> initializeLength: length digest: aDigest storage: aStorage stored: aField bodyStart: start contentSize: contentBytes signaturesSize: signatureBytes [
	decodedLength := length.
	digest := aDigest.
	storage := aStorage.
	stored := aField.
	bodyStart := start.
	contentSize := contentBytes.
	signaturesSize := signatureBytes.
	^ self
]

{ #category : #validation }
GtsV2FramePayload >> storedMatches [
	^ storage ifNotNil: [ storage storedMatches: stored ]
]

{ #category : #accessing }
GtsV2FramePayload >> plainStoredBytesUpTo: limit [
	(storage isNil or: [ storage tag ~= 1 or: [ bodyStart isNil or: [ stored end - bodyStart > limit ] ] ])
		ifTrue: [ ^ nil ].
	^ stored bytesStartingAt: bodyStart
]

{ #category : #accessing }
GtsV2FramePayload >> storedBodyStart [
	^ bodyStart
]

{ #category : #accessing }
GtsV2FramePayload >> codecCode [
	^ storage ifNotNil: [ storage codecCode ]
]

{ #category : #validation }
GtsV2FramePayload >> checkWith: budget retainDecoded: retain [
	^ self checkWith: budget retainDecoded: retain boundingNesting: false
]

{ #category : #validation }
GtsV2FramePayload >> checkWith: budget retainDecoded: retain boundingNesting: bounded [
	"With a nesting bound the decoded bytes are a CBOR root: once the digest holds, a payload with an item
	deeper than the bound is unchecked for the reason nesting_depth."
	| storedSize refusal computed keep |
	(decodedLength isNil or: [ digest isNil or: [ storage isNil or: [ bodyStart isNil ] ] ])
		ifTrue: [ ^ self damaged: nil ].
	storedSize := stored end - bodyStart.
	refusal := budget admit: decodedLength stored: storedSize content: contentSize signatures: signaturesSize.
	refusal ifNotNil: [ ^ refusal ].
	keep := retain or: [ bounded ].
	storage tag = 1 ifTrue: [
		storedSize = decodedLength ifFalse: [ ^ self damaged: 'decoded_length' ].
		computed := stored deriveWith: 'gts2 payload' prefix: #[] from: bodyStart to: stored end.
		^ self resultForDigest: computed bounding: bounded retaining: retain decoded: [
			keep ifTrue: [ stored bytesStartingAt: bodyStart ] ] ].
	storage isZstd ifTrue: [ ^ self checkZstdRetaining: retain boundingNesting: bounded ].
	^ GtsV2PayloadResult state: #unchecked reason: 'unknown_codec' count: nil
]

{ #category : #validation }
GtsV2FramePayload >> checkZstdRetaining: retain boundingNesting: bounded [
	| header decoded computed |
	decodedLength = 0 ifTrue: [ ^ self damaged: 'codec_constraint' ].
	header := self zstdHeader.
	(stored bytesStartingAt: bodyStart beginWith: header)
		ifFalse: [ ^ self damaged: 'codec_constraint' ].
	decoded := GtsZstd decompressSingleFrame: (stored bytesStartingAt: bodyStart) expectedSize: decodedLength.
	decoded ifNil: [ ^ self damaged: 'decode_failed' ].
	computed := GtsBlake3 deriveWith: 'gts2 payload' prefix: #[] bytes: decoded from: 1 to: decoded size + 1.
	^ self resultForDigest: computed bounding: bounded retaining: retain decoded: [ decoded ]
]

{ #category : #private }
GtsV2FramePayload >> zstdHeader [
	| prefix length width suffix |
	prefix := #[40 181 47 253].
	length := decodedLength.
	length < 256
		ifTrue: [ prefix := prefix, #[32]. width := 1 ]
		ifFalse: [
			length <= 65791
				ifTrue: [ prefix := prefix, #[96]. width := 2. length := length - 256 ]
				ifFalse: [ prefix := prefix, #[160]. width := 4 ] ].
	suffix := ByteArray new: width.
	1 to: width do: [ :index |
		suffix at: index put: ((length bitShift: (1 - index) * 8) bitAnd: 255) ].
	^ prefix, suffix
]

{ #category : #private }
GtsV2FramePayload >> damaged: reason [
	^ GtsV2PayloadResult state: #damaged reason: reason count: nil
]

{ #category : #private }
GtsV2FramePayload >> resultForDigest: computed bounding: bounded retaining: retain decoded: aBlock [
	| bytes |
	computed = digest ifFalse: [ ^ self damaged: 'payload_digest' ].
	bytes := aBlock value.
	(bounded and: [ GtsV2CborWalker hasItemDeeperThan: GtsV2CborWalker nestingLimit in: bytes ])
		ifTrue: [ ^ GtsV2PayloadResult state: #unchecked reason: 'nesting_depth' count: GtsV2CborWalker nestingLimit + 1 ].
	^ (GtsV2PayloadResult state: #verified reason: nil count: nil) keepDecoded: (retain ifTrue: [ bytes ])
]
