"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedReader,
	#superclass : #Object,
	#instVars : [ 'segments', 'input', 'shadow', 'openings', 'substituted' ],
	#category : #'Gts-Core'
}

{ #category : #reading }
GtsV2SealedReader class >> read: bytes segmentKeys: segmentKeys recipientKeys: recipientKeys work: work payloadBudget: payloadBudget registry: readerRegistry [
	"The sealing layer of one read: judge the sealing input under the tag-9 schedule before the file (P8 4.4, P7 2.2), read the wire items of the file, then for each segment in file order apply its keys frames and open its sealed frames (P8 7.2). Answers a GtsV2SealedReader whose segments hold the keys and sealed frames of each segment. readerRegistry is the registry version of the reader: a reader below 2 opens nothing. Signals GtsV2SealedInputRefused for an invalid input and GtsV2BudgetExhausted or GtsV2ReadCancelled where the work budget ends the read."
	| validated |
	validated := GtsV2SealedInput segmentKeys: segmentKeys recipientKeys: recipientKeys work: work.
	work boundary.
	^ self new
		readBytes: bytes
		input: validated
		work: work
		payloadBudget: payloadBudget
		registry: readerRegistry
]

{ #category : #reading }
GtsV2SealedReader >> readBytes: bytes input: validated work: work payloadBudget: payloadBudget registry: readerRegistry [
	| budget wire failed current segmentList position remaining |
	input := validated.
	budget := payloadBudget copy registryVersion: readerRegistry; yourself.
	segments := OrderedCollection new.
	substituted := OrderedCollection new.
	failed := Dictionary new.
	wire := GtsV2Wire inspect: bytes budget: budget.
	wire format = #v2 ifFalse: [ ^ self ].
	segmentList := OrderedCollection new.
	remaining := wire
		payloadBudgetAfterEventsDo: [ :event |
			event startsSegment ifTrue: [
				current := OrderedCollection new.
				position := 0.
				segmentList add: { event. current } ]
			ifFalse: [
				(current notNil and: [ self counts: event ]) ifTrue: [
					position := position + 1.
					current add: position -> event ] ] ]
		decodedWhen: [ :event | readerRegistry >= 2 and: [ event frameType = 17 ] ].
	openings := segmentList collect: [ :pair | | opener |
		opener := pair first opener.
		(opener notNil and: [ opener identifier notNil and: [ opener registry >= 2 and: [ readerRegistry >= 2 ] ] ]) ifTrue: [
			(GtsV2SealedOpening
				input: validated
				work: work
				failedOpenings: failed
				totalBudget: remaining)
				readerRegistry: readerRegistry;
				segmentItems: pair second asArray header: opener identifier registry: opener registry;
				yourself ] ].
	(openings anySatisfy: [ :opening | opening notNil and: [ opening hasFrames ] ])
		ifTrue: [ self openFramesOver: wire bytes: bytes budget: budget ].
	segments := openings collect: [ :opening | opening ifNil: [ #() ] ifNotNil: [ opening finish ] ].
	substituted do: [ :frame | self adopt: shadow outcomeAt: frame ].
	(segments anySatisfy: [ :frames | frames anySatisfy: [ :frame | frame isResolved ] ]) ifFalse: [ shadow := nil ]
]

{ #category : #folding }
GtsV2SealedReader >> openFramesOver: wire bytes: bytes budget: budget [
	"Steps 2 to 10 of P8 7.2 in the order of the fold. The read is replayed through a second wire-findings pass in which each opened sealed frame stands as its inner frame (P8 6.7), so that the rules, their state across frames and their order are those of the clear frame of the same type. A frame is opened when the replay reaches it, for a frame after the fold of its segment has stopped is not opened (P8-33)."
	| current position |
	shadow := GtsV2WireFindings
		on: bytes
		budget: budget sealedFreshCopy
		held: #()
		trusted: #()
		work: GtsV2WorkBudget unlimited.
	current := 0.
	position := 0.
	wire
		eventsDo: [ :event |
			event startsSegment
				ifTrue: [ current := current + 1. position := 0 ]
				ifFalse: [ (current > 0 and: [ self counts: event ]) ifTrue: [ position := position + 1 ] ].
			(event kind = #frame and: [ event frameType notNil and: [ event frameType between: 17 and: 18 ] ])
				ifTrue: [ self open: event at: position with: (openings at: current ifAbsent: [ nil ]) ]
				ifFalse: [ shadow observe: event ] ]
		decodedWhen: [ :event | GtsV2CommitChecks needsDecoded: event ].
	shadow finishSegment
]

{ #category : #folding }
GtsV2SealedReader >> open: event at: index with: opening [
	"Judge a keys or sealed frame and let the replay observe the frame that stands for it. An inner payload with an item deeper than the nesting bound is refused, and the frame then has no inner frame, unless its content record or typed grammar fails first."
	| stopped frame inner |
	opening ifNil: [ ^ shadow observe: (self neutral: event) ].
	stopped := shadow isFoldStopped.
	frame := opening openItemAt: index stopped: stopped.
	inner := self standIn: event for: frame.
	(frame isResolved and: [ frame inner isDeep and: [ (shadow typedFailureBeforeDepthOf: inner) isNil ] ])
		ifTrue: [
			substituted remove: frame.
			frame refuseDepth.
			inner := self neutral: event ].
	shadow observe: inner.
	stopped ifFalse: [ opening settleItemAt: index as: frame ]
]

{ #category : #folding }
GtsV2SealedReader >> standIn: event for: frame [
	"The event of the clear read that stands for a keys or sealed frame: its inner frame when the inner type is judged by the typed fold, an unknown critical frame when the inner frame is unsupported, and a neutral frame otherwise."
	| inner envelope copy |
	(frame isResolved and: [ frame opaqueReason isNil ]) ifFalse: [ ^ self neutral: event ].
	inner := frame inner.
	frame isUnsupported
		ifTrue: [ envelope := event frame sealedInnerType: 255 content: #[128] critical: true ]
		ifFalse: [
			inner frameType ifNil: [ ^ self neutral: event ].
			envelope := event frame sealedInnerType: inner frameType content: inner content critical: true ].
	substituted add: frame.
	copy := event sealedInnerFrame: envelope decoded: inner payload.
	inner isDeep ifTrue: [ copy holdDeepPayload ].
	^ copy
]

{ #category : #folding }
GtsV2SealedReader >> neutral: event [
	"The typed fold knows no frame types above 16: a keys frame and a sealed frame that is not judged as an inner frame stand as a frame of an unknown, noncritical type, which neither stops the fold nor declares anything."
	^ event sealedInnerFrame: (event frame sealedInnerType: 255 content: #[128] critical: false) decoded: (event payload ifNil: [ #[] ] ifNotNil: [ :result | result decoded ifNil: [ #[] ] ])
]

{ #category : #folding }
GtsV2SealedReader >> adopt: shadow outcomeAt: frame [
	"The findings, the fold state and the rebuilds that the typed fold gave the inner frame become those of the sealed frame; a finding that names the frame type names the sealed frame."
	| state |
	"The report of the read gives the finding of a healed link."
	frame addInnerFindings: (((shadow frameFindingsAt: frame offset) reject: [ :finding | finding first = 12 ]) collect: [ :finding |
		finding first = 6
			ifTrue: [ finding copy at: 3 put: { 2. { 2. frame frameType } }; yourself ]
			ifFalse: [ finding ] ]).
	state := shadow wireFoldStateAt: frame offset.
	(state notNil and: [ state first = 3 and: [ frame opaqueReason isNil ] ])
		ifTrue: [ frame opaqueReason: state second ].
	frame rebuilds: (shadow rebuildsAt: frame offset)
]

{ #category : #private }
GtsV2SealedReader >> counts: event [
	"Whether the event is an item of the segment with a position: not a stop, a refusal or a torn tail."
	(#(stop parityRefused resyncRefused) includes: event kind) ifTrue: [ ^ false ].
	(event kind = #framingGap and: [ event problem = 'torn_tail' ]) ifTrue: [ ^ false ].
	^ true
]

{ #category : #accessing }
GtsV2SealedReader >> shadow [
	"The wire findings of the replay in which each opened sealed frame stands as its inner frame (P8 6.7), or nil when no sealed frame was opened; the labelling replays its retained frames."
	^ shadow
]

{ #category : #accessing }
GtsV2SealedReader >> segments [
	"The keys and sealed frames of each segment, in file order, as GtsV2SealedFrame lists."
	^ segments
]

{ #category : #accessing }
GtsV2SealedReader >> openedSuppressFrames [
	"The folded sealed frames that opened to an inner suppress frame (PF-evidence check 7), each as { ordinal of its segment. sealed frame }, in file order."
	| found |
	found := OrderedCollection new.
	segments doWithIndex: [ :frames :index |
		(frames select: [ :each | each frameType = 18 and: [ each isFolded and: [ each inner frameType = 7 ] ] ])
			do: [ :sealed | found add: { index - 1. sealed } ] ].
	^ found
]

{ #category : #accessing }
GtsV2SealedReader >> unopenedSealedCount [
	^ (segments inject: 0 into: [ :sum :frames |
		sum + (frames count: [ :each | each frameType = 18 and: [ each isFolded not ] ]) ])
]
