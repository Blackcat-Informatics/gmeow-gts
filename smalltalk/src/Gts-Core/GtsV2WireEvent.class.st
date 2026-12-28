"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2WireEvent,
	#superclass : #Object,
	#instVars : [ 'kind', 'offset', 'end', 'problem', 'opener', 'frame', 'link', 'effectiveIdentifier', 'storedMatches', 'payload', 'closingClaimFailure', 'scanned', 'framingFailure', 'parityDamaged', 'parityFinding', 'parityShardFindings', 'resumptionAnchor', 'parityGap', 'detached', 'unknownItemKind', 'suppressItem', 'framedSuppress', 'unreadableOpenerOffset', 'unknownParityGeometry', 'segmentRegistry', 'framingOpener', 'framingFrame', 'framingLink', 'framingIdentifier', 'depthFailure' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2WireEvent class >> kind: aKind from: start to: finish problem: aProblem [
	^ self new initializeKind: aKind from: start to: finish problem: aProblem
]

{ #category : #initialization }
GtsV2WireEvent >> initializeKind: aKind from: start to: finish problem: aProblem [
	kind := aKind.
	offset := start.
	end := finish.
	problem := aProblem.
	^ self
]

{ #category : #copying }
GtsV2WireEvent >> postCopy [
	super postCopy.
	opener ifNotNil: [
		opener := opener copy.
		effectiveIdentifier := opener identifier ]
]

{ #category : #accessing }
GtsV2WireEvent >> kind [
	^ kind
]

{ #category : #accessing }
GtsV2WireEvent >> offset [
	^ offset
]

{ #category : #accessing }
GtsV2WireEvent >> end [
	^ end
]

{ #category : #accessing }
GtsV2WireEvent >> problem [
	^ problem
]

{ #category : #accessing }
GtsV2WireEvent >> unknownItemKind [
	^ unknownItemKind
]

{ #category : #initialization }
GtsV2WireEvent >> unknownItemKind: code [
	unknownItemKind := code
]

{ #category : #accessing }
GtsV2WireEvent >> isSuppressItem [
	"Whether the event is a frame item of type suppress that no header makes readable, which is delimited and never folded (P7 1.3, VISIBILITY)."
	^ suppressItem == true
]

{ #category : #accessing }
GtsV2WireEvent >> isFramedSuppress [
	"Whether the item is a frame item whose frame type is the uint 7, suppress, whatever its envelope holds (PF-container check 1 counts such items of a readable segment)."
	^ framedSuppress == true
]

{ #category : #initialization }
GtsV2WireEvent >> framedSuppress: aBoolean [
	framedSuppress := aBoolean
]

{ #category : #initialization }
GtsV2WireEvent >> suppressItem: aBoolean [
	suppressItem := aBoolean
]

{ #category : #accessing }
GtsV2WireEvent >> closingProblem: reason [
	problem := reason
]

{ #category : #accessing }
GtsV2WireEvent >> closingClaimFailure [
	^ closingClaimFailure
]

{ #category : #accessing }
GtsV2WireEvent >> closingClaimFailure: reason [
	closingClaimFailure := reason
]

{ #category : #accessing }
GtsV2WireEvent >> opener [
	^ opener
]

{ #category : #accessing }
GtsV2WireEvent >> statedOpenerOffset [
	^ opener ifNil: [ unreadableOpenerOffset ] ifNotNil: [ opener statedOffset ]
]

{ #category : #initialization }
GtsV2WireEvent >> unreadableOpenerOffset: value [
	unreadableOpenerOffset := value.
	^ self
]

{ #category : #accessing }
GtsV2WireEvent >> frameType [
	^ frame ifNotNil: [ frame frameType ]
]

{ #category : #accessing }
GtsV2WireEvent >> frame [
	^ frame
]

{ #category : #accessing }
GtsV2WireEvent >> link [
	^ link
]

{ #category : #accessing }
GtsV2WireEvent >> effectiveIdentifier [
	^ effectiveIdentifier
]

{ #category : #accessing }
GtsV2WireEvent >> storedMatches [
	^ storedMatches
]

{ #category : #accessing }
GtsV2WireEvent >> payload [
	^ payload
]

{ #category : #accessing }
GtsV2WireEvent >> scanned [
	^ scanned = true
]

{ #category : #testing }
GtsV2WireEvent >> failsFraming [
	^ framingFailure = true
]

{ #category : #initialization }
GtsV2WireEvent >> framingFailure: failed [
	framingFailure := failed
]

{ #category : #initialization }
GtsV2WireEvent >> framingOpener: anOpener frame: aFrame [
	"The opener or the frame envelope as a reader of registry version 1 reads it, by which framing is judged (P1 6.7)."
	framingOpener := anOpener.
	framingFrame := aFrame
]

{ #category : #accessing }
GtsV2WireEvent >> framingFrame [
	^ framingFrame
]

{ #category : #accessing }
GtsV2WireEvent >> framingRegistry [
	"The version of the segment that the item opens, or nil when a reader of registry version 1 checks no link there."
	^ self framingIdentifier ifNotNil: [ (framingOpener ifNil: [ opener ]) registry ]
]

{ #category : #accessing }
GtsV2WireEvent >> framingLink [
	"The link state of a frame in the chain that decides framing, or nil for another item."
	^ framingLink
]

{ #category : #accessing }
GtsV2WireEvent >> framingIdentifier [
	"The identifier that the item gives to the chain that decides framing, or nil."
	^ self startsSegment
		ifTrue: [ (framingOpener ifNil: [ opener ]) ifNotNil: [ :read | read identifier ] ]
		ifFalse: [ framingIdentifier ]
]

{ #category : #initialization }
GtsV2WireEvent >> framingLink: state identifier: identifier [
	framingLink := state.
	framingIdentifier := identifier
]

{ #category : #initialization }
GtsV2WireEvent >> markScanned [
	scanned := true
]

{ #category : #initialization }
GtsV2WireEvent >> resyncRefusal: result [
	payload := result
]

{ #category : #accessing }
GtsV2WireEvent >> resumptionAnchor [
	^ resumptionAnchor
]

{ #category : #testing }
GtsV2WireEvent >> isParityGap [
	^ parityGap = true
]

{ #category : #initialization }
GtsV2WireEvent >> markParityGap [
	parityGap := true
]

{ #category : #testing }
GtsV2WireEvent >> detached [
	^ detached = true
]

{ #category : #initialization }
GtsV2WireEvent >> markDetached [
	detached := true
]

{ #category : #initialization }
GtsV2WireEvent >> resumeFrom: anchor checkedPayload: result [
	resumptionAnchor := anchor.
	payload := result.
	link := #linked
]

{ #category : #validation }
GtsV2WireEvent >> checkPayloadWith: budget retainDecoded: retain [
	^ self checkPayloadWith: budget retainDecoded: retain references: nil
]

{ #category : #validation }
GtsV2WireEvent >> checkPayloadWith: budget retainDecoded: retain references: table [
	"A reference table answers the lookup of a stored_reference (P1-40c); without one every reference is unresolved."
	| raw |
	frame ifNil: [ ^ self ].
	raw := frame payload.
	storedMatches := raw storedMatches.
	payload := raw checkWith: budget retainDecoded: retain
		nestingTyped: ((self payloadIsRootFor: budget registryVersion)
			ifTrue: [ [ :bytes :position | self typedFailureIn: bytes before: position reader: budget registryVersion ] ])
		references: (table ifNotNil: [ [ :position | table targetAt: position type: frame frameType ] ]).
	payload typedFailure ifNotNil: [ :reason | problem ifNil: [ problem := reason. depthFailure := true ] ].
	payload reason = 'codec_constraint' ifTrue: [
		problem
			ifNil: [ problem := payload reason ]
			ifNotNil: [ payload := GtsV2PayloadResult state: #damaged reason: nil count: nil ] ]
]

{ #category : #accessing }
GtsV2WireEvent >> segmentRegistry [
	"The registry version of the segment that holds the frame; 1 when the segment has no readable opener."
	^ segmentRegistry ifNil: [ 1 ]
]

{ #category : #initialization }
GtsV2WireEvent >> segmentRegistry: version [
	segmentRegistry := version
]

{ #category : #validation }
GtsV2WireEvent >> typedFailureIn: bytes before: position reader: reader [
	"The reason of the first failure of the typed grammar of the frame type that the bytes before the
	one-based position decide, or nil when the grammar reaches that position first or the frame type has
	no payload grammar here. An unknown code is judged by P1 section 2.7 against the segment's registry
	version and the reader's."
	(problem isNil and: [ self payloadIsRootFor: reader ]) ifFalse: [ ^ nil ].
	^ self class
		typedFailureOfType: self frameType
		content: frame content
		in: bytes
		before: position
		registry: self segmentRegistry
		reader: reader
]

{ #category : #validation }
GtsV2WireEvent class >> typedFailureOfType: type content: content in: bytes before: position registry: registry reader: reader [
	"The reason of the first failure of the typed grammar of a payload of the frame type, with its content
	record as a field, that the bytes before the one-based position decide, or nil when the grammar reaches
	that position first. The registry is that of the segment that holds the frame and the reader is the
	registry version that the reader declares (P1 section 2.7)."
	^ [ [ type = 6
			ifTrue: [ GtsV2BindingRecords firstFailureIn: bytes refusedAt: position registry: registry reader: reader ]
			ifFalse: [
				type = 7
					ifTrue: [ GtsV2BindingRecords firstSuppressionFailureIn: bytes refusedAt: position registry: registry reader: reader ]
					ifFalse: [
						type = 13
							ifTrue: [ GtsV2Pack firstFailureIn: bytes content: content refusedAt: position registry: registry reader: reader ]
							ifFalse: [
								(type between: 2 and: 5)
									ifTrue: [
										[ GtsV2RdfRows
											decodeType: type
											content: content
											bytes: bytes
											refusedAt: position
											registry: registry
											reader: reader.
										nil ]
											on: GtsV2UnknownContentCode
											do: [ :unknown | nil ] ]
									ifFalse: [
										GtsV2PayloadGrammar
											firstFailureOfType: type
											content: content
											bytes: bytes
											refusedAt: position
											registry: registry
											reader: reader ] ] ] ] ]
		on: GtsV2EnvelopeError
		do: [ :error | error messageText ] ]
		on: GtsV2FramingError
		do: [ :error | error messageText = 'nesting_depth' ifFalse: [ 'wrong_length' ] ]
]

{ #category : #testing }
GtsV2WireEvent >> holdsDeepPayload [
	"Whether the decoded payload holds an item at depth NESTING_LIMIT + 1, refused or decided first by a shallow typed failure (P1 6.3a). The unchecked payload of a stored_reference whose target was refused is the target's (P1-40c): the frame makes no refusal of its own."
	(payload isNil or: [ payload isInherited ]) ifTrue: [ ^ false ].
	^ payload typedFailure notNil or: [ payload state = #unchecked and: [ payload reason = 'nesting_depth' ] ]
]

{ #category : #validation }
GtsV2WireEvent >> refuseForDepth [
	"The frame's content is not interpreted (P1 6.3a, shallow findings): the depth refusal of its payload stands, whatever its content record and the shallower items of the payload hold."
	depthFailure = true ifTrue: [ problem := nil. depthFailure := false ].
	payload := GtsV2PayloadResult state: #unchecked reason: 'nesting_depth' count: GtsV2CborWalker nestingLimit + 1
]

{ #category : #validation }
GtsV2WireEvent >> standForContentValue: reason [
	"A rule on a value of the content record decides the frame before its payload grammar (P1 6.3a, shallow findings; P3 1.4, step 1): the payload state is verified and no depth refusal is made. The reasons unsupported_critical and unknown_frame_type are outcomes of a value of a newer registry version and set no problem."
	(depthFailure = true or: [ problem isNil ]) ifTrue: [
		problem := (#('unsupported_critical' 'unknown_frame_type') includes: reason) ifFalse: [ reason ].
		depthFailure := problem notNil ].
	payload := GtsV2PayloadResult state: #verified reason: nil count: nil
]

{ #category : #testing }
GtsV2WireEvent >> isDamagedParity [
	^ parityDamaged = true
]

{ #category : #testing }
GtsV2WireEvent >> hasUnknownParityGeometry [
	^ unknownParityGeometry = true
]

{ #category : #initialization }
GtsV2WireEvent >> markUnknownParityGeometry [
	unknownParityGeometry := true
]

{ #category : #initialization }
GtsV2WireEvent >> markParityDamaged [
	parityDamaged := true
]

{ #category : #accessing }
GtsV2WireEvent >> parityFinding [
	^ parityFinding
]

{ #category : #initialization }
GtsV2WireEvent >> parityFinding: aFinding [
	parityFinding := aFinding
]

{ #category : #accessing }
GtsV2WireEvent >> parityShardFindings [
	^ parityShardFindings ifNil: [ #() ]
]

{ #category : #initialization }
GtsV2WireEvent >> parityShardFindings: findings [
	parityShardFindings := findings
]

{ #category : #initialization }
GtsV2WireEvent >> opener: anOpener frame: aFrame [
	opener := anOpener.
	frame := aFrame.
	effectiveIdentifier := opener ifNotNil: [ opener identifier ].
	^ self
]

{ #category : #initialization }
GtsV2WireEvent >> link: state effectiveIdentifier: identifier [
	link := state.
	effectiveIdentifier := identifier
]

{ #category : #testing }
GtsV2WireEvent >> startsSegment [
	^ kind = #header or: [ kind = #resync ]
]

{ #category : #copying }
GtsV2WireEvent >> sealedInnerFrame: envelope decoded: bytes reader: reader [
	"As sealedInnerFrame:decoded:, with the nesting bound and the shallow typed failure of a clear frame of the inner type applied to the decoded payload for a reader of the registry version (P8 7.2 DEPTH; P1 6.3a)."
	| copy refusal |
	copy := self sealedInnerFrame: envelope decoded: bytes.
	(copy payloadIsRootFor: reader) ifFalse: [ ^ copy ].
	refusal := GtsV2CborWalker positionOfFirstItemDeeperThan: GtsV2CborWalker nestingLimit in: bytes.
	refusal ifNil: [ ^ copy ].
	copy sealedRefuseAt: refusal in: bytes reader: reader.
	^ copy
]

{ #category : #private }
GtsV2WireEvent >> sealedRefuseAt: refusal in: bytes reader: reader [
	| failure |
	failure := self typedFailureIn: bytes before: refusal reader: reader.
	failure ifNil: [ ^ self refuseForDepth ].
	payload := (GtsV2PayloadResult state: #verified reason: nil count: nil) typedFailure: failure.
	problem := failure.
	depthFailure := true
]

{ #category : #private }
GtsV2WireEvent >> sealedInnerFrame: envelope decoded: bytes [
	"A copy of the event of a sealed frame that stands as its inner frame (P8 6.7): the position, link and identifier of the sealed frame, the envelope of the inner frame and its verified decoded payload."
	| saved copy |
	saved := effectiveIdentifier.
	copy := self copy.
	copy sealedAdopt: envelope decoded: bytes identifier: saved.
	^ copy
]

{ #category : #private }
GtsV2WireEvent >> sealedAdopt: envelope decoded: bytes identifier: identifier [
	frame := envelope.
	effectiveIdentifier := identifier.
	payload := (GtsV2PayloadResult state: #verified reason: nil count: nil) keepDecoded: bytes
]

{ #category : #initialization }
GtsV2WireEvent >> initializeSignatureFrom: event [
	"Keep the envelope and final link fields needed at R20 without retaining decoded payloads."
	kind := #frame.
	offset := event offset.
	frame := event frame.
	link := event link.
	detached := event detached.
	effectiveIdentifier := event effectiveIdentifier.
	^ self
]

{ #category : #testing }
GtsV2WireEvent >> isIndex [
	^ self frameType = 15 or: [ frame notNil and: [ frame isStructuralIndex ] ]
]

{ #category : #testing }
GtsV2WireEvent >> payloadIsRootFor: reader [
	"Whether the decoded payload is a CBOR root that a reader of the registry version measures for depth (P1 6.3a): the reader's version holds the frame's type and the payload of that type is CBOR, whatever version the segment declares. The keys, certification and source_index payloads are not measured: their grammars name every item, none as deep as the bound, so a grammar that runs fails before any refusal."
	| type |
	frame ifNil: [ ^ false ].
	type := frame frameType.
	type ifNil: [ ^ false ].
	^ (#(1 2 3 4 5 6 7 10 11 13 15 19 21 22 24 25) includes: type)
		and: [ type <= (GtsV2UnknownContentCode lastFrameTypeFor: reader) ]
]
