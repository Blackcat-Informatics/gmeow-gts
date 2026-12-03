Extension { #name : #GtsV2FramePayload }

{ #category : #'*Gts-Core' }
GtsV2FramePayload >> sealedDecodedLength [
	^ decodedLength
]

{ #category : #'*Gts-Core' }
GtsV2FramePayload >> sealedDigest [
	^ digest
]

{ #category : #'*Gts-Core' }
GtsV2FramePayload >> sealedStorageTag [
	^ storage ifNotNil: [ storage tag ]
]

{ #category : #'*Gts-Core' }
GtsV2FramePayload >> sealedStoredBytes [
	"The stored payload bytes whatever the storage field says, or nil when the payload is outside its grammar."
	^ bodyStart ifNotNil: [ stored bytesStartingAt: bodyStart ]
]

{ #category : #'*Gts-Core' }
GtsV2FramePayload >> sealedStoredLength [
	^ bodyStart ifNotNil: [ stored end - bodyStart ]
]

{ #category : #'*Gts-Core' }
GtsV2FramePayload >> sealedAdmitTo: budget [
	"Count this frame in the total decoded length that a payload budget keeps, as the payload check does (P1 5.4 step 1); answers the refusal or nil."
	(decodedLength isNil or: [ digest isNil or: [ storage isNil or: [ bodyStart isNil ] ] ]) ifTrue: [ ^ nil ].
	^ budget admit: decodedLength stored: stored end - bodyStart content: contentSize signatures: signaturesSize
]
