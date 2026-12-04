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
	^ self checkWith: budget retainDecoded: retain nestingTyped: nil
]

{ #category : #validation }
GtsV2FramePayload >> checkWith: budget retainDecoded: retain nestingTyped: typed [
	"A nil typed block applies no nesting bound. Otherwise the decoded bytes are a CBOR root: once the digest
	holds, the typed grammar runs over the bytes in order. The block takes the decoded bytes and the
	one-based position of the first item deeper than the bound, and answers the reason of a typed failure
	that the bytes before that position decide, or nil. That failure stands, without a depth refusal;
	otherwise the payload is unchecked for the reason nesting_depth."
	| storedSize refusal computed keep |
	(decodedLength isNil or: [ digest isNil or: [ storage isNil or: [ bodyStart isNil ] ] ])
		ifTrue: [ ^ self damaged: nil ].
	storedSize := stored end - bodyStart.
	refusal := budget admit: decodedLength stored: storedSize content: contentSize signatures: signaturesSize.
	refusal ifNotNil: [ ^ refusal ].
	keep := retain or: [ typed notNil ].
	storage tag = 1 ifTrue: [
		storedSize = decodedLength ifFalse: [ ^ self damaged: 'decoded_length' ].
		computed := stored deriveWith: 'gts2 payload' prefix: #[] from: bodyStart to: stored end.
		^ self resultForDigest: computed nestingTyped: typed retaining: retain decoded: [
			keep ifTrue: [ stored bytesStartingAt: bodyStart ] ] ].
	storage isZstd ifTrue: [ ^ self checkZstdRetaining: retain nestingTyped: typed ].
	^ GtsV2PayloadResult state: #unchecked reason: 'unknown_codec' count: nil
]

{ #category : #validation }
GtsV2FramePayload >> checkZstdRetaining: retain nestingTyped: typed [
	| header decoded computed |
	decodedLength = 0 ifTrue: [ ^ self damaged: 'codec_constraint' ].
	header := self zstdHeader.
	(stored bytesStartingAt: bodyStart beginWith: header)
		ifFalse: [ ^ self damaged: 'codec_constraint' ].
	decoded := GtsZstd decompressSingleFrame: (stored bytesStartingAt: bodyStart) expectedSize: decodedLength.
	decoded ifNil: [ ^ self damaged: 'decode_failed' ].
	computed := GtsBlake3 deriveWith: 'gts2 payload' prefix: #[] bytes: decoded from: 1 to: decoded size + 1.
	^ self resultForDigest: computed nestingTyped: typed retaining: retain decoded: [ decoded ]
]

{ #category : #private }
GtsV2FramePayload >> zstdHeader [
	"The sole compressed frame header assigned to the decoded length (P1)."
	^ GtsV2CanonicalStorage headerFor: decodedLength
]

{ #category : #private }
GtsV2FramePayload >> damaged: reason [
	^ GtsV2PayloadResult state: #damaged reason: reason count: nil
]

{ #category : #private }
GtsV2FramePayload >> resultForDigest: computed nestingTyped: typed retaining: retain decoded: aBlock [
	| bytes refusal failure |
	computed = digest ifFalse: [ ^ self damaged: 'payload_digest' ].
	bytes := aBlock value.
	refusal := typed ifNotNil: [ GtsV2CborWalker positionOfFirstItemDeeperThan: GtsV2CborWalker nestingLimit in: bytes ].
	refusal ifNotNil: [
		failure := typed value: bytes value: refusal.
		^ failure
			ifNil: [ GtsV2PayloadResult state: #unchecked reason: 'nesting_depth' count: GtsV2CborWalker nestingLimit + 1 ]
			ifNotNil: [ (GtsV2PayloadResult state: #verified reason: nil count: nil) typedFailure: failure ] ].
	^ (GtsV2PayloadResult state: #verified reason: nil count: nil) keepDecoded: (retain ifTrue: [ bytes ])
]

{ #category : #accessing }
GtsV2FramePayload >> sealedDecodedLength [
	^ decodedLength
]

{ #category : #accessing }
GtsV2FramePayload >> sealedDigest [
	^ digest
]

{ #category : #accessing }
GtsV2FramePayload >> sealedStorageTag [
	^ storage ifNotNil: [ storage tag ]
]

{ #category : #accessing }
GtsV2FramePayload >> sealedStoredBytes [
	"The stored payload bytes whatever the storage field says, or nil when the payload is outside its grammar."
	^ bodyStart ifNotNil: [ stored bytesStartingAt: bodyStart ]
]

{ #category : #accessing }
GtsV2FramePayload >> sealedStoredLength [
	^ bodyStart ifNotNil: [ stored end - bodyStart ]
]

{ #category : #validation }
GtsV2FramePayload >> sealedAdmitTo: budget [
	"Count this frame in the total decoded length that a payload budget keeps, as the payload check does (P1 5.4 step 1); answers the refusal or nil."
	(decodedLength isNil or: [ digest isNil or: [ storage isNil or: [ bodyStart isNil ] ] ]) ifTrue: [ ^ nil ].
	^ budget admit: decodedLength stored: stored end - bodyStart content: contentSize signatures: signaturesSize
]
