"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2WireEvent,
	#superclass : #Object,
	#instVars : [ 'kind', 'offset', 'end', 'problem', 'opener', 'frame', 'link', 'effectiveIdentifier', 'storedMatches', 'payload', 'closingClaimFailure', 'scanned', 'framingFailure', 'parityDamaged', 'parityFinding', 'parityShardFindings', 'resumptionAnchor', 'parityGap', 'detached', 'unknownItemKind', 'suppressItem', 'framedSuppress', 'unreadableOpenerOffset', 'unknownParityGeometry', 'segmentRegistry', 'framingOpener', 'framingFrame', 'framingLink', 'framingIdentifier', 'hasTypedProblem', 'afterStop' ],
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
		nestingTyped: ((budget boundsNesting and: [ self hasTypedPayload ])
			ifTrue: [ [ :bytes :position | self typedFailureIn: bytes before: position reader: budget registryVersion ] ])
		references: (table ifNotNil: [ [ :position | table targetAt: position type: frame frameType ] ]).
	payload typedFailure ifNotNil: [ :reason | self typedFailure: reason ].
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

{ #category : #'nesting bound' }
GtsV2WireEvent >> afterStop: aBoolean [
	"Whether the fold of the segment had stopped before this frame."
	afterStop := aBoolean
]

{ #category : #validation }
GtsV2WireEvent >> typedFailureIn: bytes before: position reader: reader [
	"The first typed failure as the wire read judges it alone: the id base of a terms frame is its own, and no rule that needs an earlier item is judged."
	^ self typedFailureIn: bytes before: position reader: reader base: nil headerOffset: nil
]

{ #category : #validation }
GtsV2WireEvent >> typedFailureIn: bytes before: position reader: reader base: base headerOffset: headerOffset [
	"The reason of the first failure of the content record, or of the typed grammar of the frame type that the
	bytes before the one-based position decide; #closed for a grammar that names every item, none as deep as
	the bound, and that another part judges; or nil when no failure comes first. An unknown code is judged by
	P1 section 2.7 against the segment's registry version and the reader's: a value of a later version is no
	failure. The base is the count of the terms before the frame, and the header offset is that of the segment."
	| outcome |
	(problem isNil and: [ self hasTypedPayload ]) ifFalse: [ ^ nil ].
	(#(17 26) includes: self frameType) ifTrue: [ ^ #closed ].
	outcome := self outcomeIn: bytes before: position reader: reader base: base headerOffset: headerOffset.
	^ outcome == #unsupported_critical ifFalse: [ outcome ]
]

{ #category : #validation }
GtsV2WireEvent >> outcomeIn: bytes before: position reader: reader base: base headerOffset: headerOffset [
	"The first outcome of the content record and the payload in the order of their bytes: a reason, #unsupported_critical for a value that only a later registry version can hold, or nil. A payload that is no CBOR root has no grammar here."
	self hasTypedPayload ifFalse: [ ^ nil ].
	^ [ [ [ self judge: bytes before: position reader: reader base: base headerOffset: headerOffset ]
		on: GtsV2UnknownContentCode
		do: [ :unknown | #unsupported_critical ] ]
		on: GtsV2EnvelopeError
		do: [ :error | error messageText ] ]
		on: GtsV2FramingError
		do: [ :error | error messageText = 'nesting_depth' ifFalse: [ 'wrong_length' ] ]
]

{ #category : #private }
GtsV2WireEvent >> judge: bytes before: position reader: reader base: base headerOffset: headerOffset [
	| type registry |
	type := self frameType.
	registry := self segmentRegistry.
	type = 6 ifTrue: [ ^ GtsV2BindingRecords firstFailureIn: bytes refusedAt: position registry: registry reader: reader ].
	type = 7 ifTrue: [ ^ GtsV2BindingRecords firstSuppressionFailureIn: bytes refusedAt: position registry: registry reader: reader ].
	type = 13 ifTrue: [ ^ GtsV2Pack firstFailureIn: bytes content: frame content refusedAt: position registry: registry reader: reader ].
	(type between: 2 and: 5) ifTrue: [
		GtsV2RdfRows decodeType: type content: frame content bytes: bytes refusedAt: position registry: registry reader: reader.
		^ nil ].
	(#(19 20 22 24) includes: type) ifTrue: [
		GtsV2MetadataGrammar check: type content: frame content bytes: bytes refusedAt: position
			registry: registry reader: reader headerOffset: headerOffset.
		^ nil ].
	(afterStop == true and: [ #(15 21) includes: type ]) ifTrue: [
		^ GtsV2PayloadGrammar firstFailureOfIndexAfterStop: type = 21 bytes: bytes refusedAt: position
			registry: registry reader: reader ].
	^ GtsV2PayloadGrammar firstFailureOfType: type content: frame content bytes: bytes refusedAt: position
		registry: registry reader: reader base: base
]

{ #category : #validation }
GtsV2WireEvent >> undoTypedFailure [
	"The content phase settles the payload anew, with the final link, the running term count and the state of the fold (P1 6.3a)."
	hasTypedProblem == true ifFalse: [ ^ self ].
	hasTypedProblem := false.
	problem := nil
]

{ #category : #validation }
GtsV2WireEvent >> typedFailure: reason [
	"The failure of the typed grammar that stands before a refusal for depth is the problem of the frame."
	problem ifNotNil: [ ^ self ].
	problem := reason.
	hasTypedProblem := true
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
GtsV2WireEvent >> sealedInnerFrame: envelope decoded: bytes [
	"A copy of the event of a sealed frame that stands as its inner frame (P8 6.7): the position, link and identifier of the sealed frame, the envelope of the inner frame and its verified decoded payload."
	| saved copy |
	saved := effectiveIdentifier.
	copy := self copy.
	copy sealedAdopt: envelope decoded: bytes identifier: saved.
	^ copy
]

{ #category : #copying }
GtsV2WireEvent >> holdDeepPayload [
	"The decoded payload holds an item deeper than the nesting bound, and the content phase settles its outcome."
	payload deepBytes: payload decoded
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
GtsV2WireEvent >> hasTypedPayload [
	"Whether the decoded payload of the frame type is a CBOR root (P1 6.3a), whatever the registry version of the segment."
	^ #(1 2 3 4 5 6 7 10 11 13 15 17 19 20 21 22 24 25 26) includes: self frameType
]
