"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2FramePayload,
	#superclass : #Object,
	#instVars : [ 'decodedLength', 'digest', 'storage', 'stored', 'bodyStart', 'contentSize', 'signaturesSize', 'referenceFault', 'container' ],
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

{ #category : #accessing }
GtsV2FramePayload >> referenceFault: aBoolean [
	"Whether the envelope breaks a rule of stored_reference (P1-40b) or the plain storage of an index (P1 3.2), which leaves the payload damaged at step 0 of P1 5.4."
	referenceFault := aBoolean
]

{ #category : #accessing }
GtsV2FramePayload >> container: aBoolean [
	"Whether the payload is the ciphertext of a sealed frame. Its check takes the stored bytes, whatever form or codec a storage field inside its grammar names (P8 7.2 step 1, P1 5.4 step 0)."
	container := aBoolean
]

{ #category : #testing }
GtsV2FramePayload >> isIllTyped [
	"Whether a field that the payload check reads breaks its rule, which leaves the payload damaged without a check (P1 3.1)."
	^ decodedLength isNil or: [ digest isNil or: [ bodyStart isNil or: [
		container ~= true and: [ storage isNil or: [ referenceFault = true ] ] ] ] ]
]

{ #category : #testing }
GtsV2FramePayload >> isReference [
	^ storage notNil and: [ storage isReference ]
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
	^ self checkWith: budget retainDecoded: retain nestingTyped: typed references: nil
]

{ #category : #validation }
GtsV2FramePayload >> checkWith: budget retainDecoded: retain nestingTyped: typed references: lookup [
	"A stored_reference (P1 3.1a) takes the decoded bytes of its target from the lookup block, which answers the payload result of the ordinary position it is given, or nil where no position is eligible; without a lookup the reference is unresolved. A nil typed block applies no nesting bound. Otherwise the decoded bytes are a CBOR root: once the digest
	holds, the typed grammar runs over the bytes in order. The block takes the decoded bytes and the
	one-based position of the first item deeper than the bound, and answers the reason of a typed failure
	that the bytes before that position decide, #closed for a grammar that always fails there, or nil. That failure stands, without a depth refusal;
	otherwise the payload is unchecked for the reason nesting_depth. Either outcome keeps the bytes, from which
	the content phase settles it with the final link, the running term count and the state of the fold."
	| storedSize refusal computed keep |
	self isIllTyped ifTrue: [ ^ self damaged: nil ].
	storedSize := stored end - bodyStart.
	refusal := budget admit: decodedLength stored: storedSize content: contentSize signatures: signaturesSize.
	refusal ifNotNil: [ ^ refusal ].
	keep := retain or: [ typed notNil ].
	(container ~= true and: [ storage isReference ]) ifTrue: [ ^ self checkReference: lookup retaining: retain nestingTyped: typed ].
	(container = true or: [ storage tag = 1 ]) ifTrue: [
		storedSize = decodedLength ifFalse: [ ^ self damaged: 'decoded_length' ].
		computed := stored deriveWith: 'gts2 payload' prefix: #[] from: bodyStart to: stored end.
		^ self resultForDigest: computed nestingTyped: typed retaining: retain decoded: [
			keep ifTrue: [ stored bytesStartingAt: bodyStart ] ] ].
	storage isZstd ifTrue: [ ^ self checkZstdRetaining: retain nestingTyped: typed ].
	^ GtsV2PayloadResult state: #unchecked reason: 'unknown_codec' count: nil
]

{ #category : #validation }
GtsV2FramePayload >> checkReference: lookup retaining: retain nestingTyped: typed [
	"P1-40c, steps 1 to 3: only the verified bytes of a direct target stand; the length and the digest are then judged over them as for a plain payload."
	| target |
	target := lookup ifNotNil: [ lookup value: storage target ].
	(target isNil or: [ target state = #damaged ]) ifTrue: [ ^ self damaged: 'reference_target' ].
	(typed notNil and: [ target deepBytes notNil ]) ifTrue: [
		^ (GtsV2PayloadResult state: #unchecked reason: nil count: nil)
			follow: target resuming: [ self checkReferenced: target deepBytes retaining: retain nestingTyped: typed ];
			yourself ].
	target state = #unchecked ifTrue: [
		^ (GtsV2PayloadResult state: #unchecked reason: target reason count: target count) markInherited ].
	^ self checkReferenced: target decoded retaining: retain nestingTyped: typed
]

{ #category : #validation }
GtsV2FramePayload >> checkReferenced: decoded retaining: retain nestingTyped: typed [
	decoded size = decodedLength ifFalse: [ ^ self damaged: 'decoded_length' ].
	^ self
		resultForDigest: (GtsBlake3 deriveWith: 'gts2 payload' prefix: #[] bytes: decoded from: 1 to: decoded size + 1)
		nestingTyped: typed retaining: retain decoded: [ decoded ]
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
			ifNil: [ (GtsV2PayloadResult state: #unchecked reason: nil count: nil) refuseDepth; deepBytes: bytes; yourself ]
			ifNotNil: [ (GtsV2PayloadResult state: #verified reason: nil count: nil) failTyped: (failure == #closed ifFalse: [ failure ]); deepBytes: bytes; yourself ] ].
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
GtsV2FramePayload >> storedSizes [
	"The lengths of the stored payload, the content element and the signatures element, in that order."
	^ { bodyStart ifNil: [ 0 ] ifNotNil: [ stored end - bodyStart ]. contentSize. signaturesSize }
]

{ #category : #accessing }
GtsV2FramePayload >> sealedStoredLength [
	^ bodyStart ifNotNil: [ stored end - bodyStart ]
]
