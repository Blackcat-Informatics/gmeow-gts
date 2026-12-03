Extension { #name : #GtsV2FrameEnvelope }

{ #category : #'*Gts-Core' }
GtsV2FrameEnvelope >> sealedCritical [
	"The envelope field critical as read: true, false or nil when it is not a flag."
	^ critical
]

{ #category : #'*Gts-Core' }
GtsV2FrameEnvelope >> sealedTransparentFlag [
	"The envelope field transparent as read: true, false or nil when it is not a flag."
	^ transparent
]

{ #category : #'*Gts-Core' }
GtsV2FrameEnvelope >> sealedInnerType: type content: contentBytes critical: flag [
	"A copy of the envelope that stands as the inner frame of a sealed frame (P8 6.7): the frame type, the content record and the critical and transparent columns of the inner type, with the identifier and the signatures of the sealed frame."
	| copy |
	copy := self copy.
	copy sealedAdoptType: type critical: flag content: (GtsV2Field
		walker: (GtsV2CborWalker on: contentBytes)
		from: 1
		to: contentBytes size + 1).
	^ copy
]

{ #category : #'*Gts-Core' }
GtsV2FrameEnvelope >> sealedAdoptType: type critical: flag content: field [
	frameType := type.
	content := field.
	critical := flag.
	transparent := false.
	problem := nil
]
