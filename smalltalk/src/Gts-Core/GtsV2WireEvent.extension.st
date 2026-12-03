Extension { #name : #GtsV2WireEvent }

{ #category : #'*Gts-Core' }
GtsV2WireEvent >> sealedInnerFrame: envelope decoded: bytes [
	"A copy of the event of a sealed frame that stands as its inner frame (P8 6.7): the position, link and identifier of the sealed frame, the envelope of the inner frame and its verified decoded payload."
	| saved copy |
	saved := effectiveIdentifier.
	copy := self copy.
	copy sealedAdopt: envelope decoded: bytes identifier: saved.
	^ copy
]

{ #category : #'*Gts-Core' }
GtsV2WireEvent >> sealedAdopt: envelope decoded: bytes identifier: identifier [
	frame := envelope.
	effectiveIdentifier := identifier.
	payload := (GtsV2PayloadResult state: #verified reason: nil count: nil) keepDecoded: bytes
]
