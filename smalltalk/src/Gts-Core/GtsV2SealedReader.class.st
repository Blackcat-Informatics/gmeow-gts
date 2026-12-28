"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedReader,
	#superclass : #Object,
	#instVars : [ 'segments', 'input', 'shadow', 'reader' ],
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
GtsV2SealedReader >> readBytes: bytes input: validated work: work payloadBudget: budget registry: readerRegistry [
	| wire failed current segmentList position remaining stops |
	input := validated.
	reader := readerRegistry.
	segments := OrderedCollection new.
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
	stops := self clearStopsOver: wire bytes: bytes budget: budget segments: segmentList registry: readerRegistry.
	segmentList do: [ :pair | | opener opening |
		opener := pair first opener.
		opening := GtsV2SealedOpening
			input: validated
			work: work
			failedOpenings: failed
			totalBudget: remaining.
		opening readerRegistry: readerRegistry.
		opening clearStops: stops.
		(opener notNil and: [ opener identifier notNil and: [ opener registry >= 2 and: [ readerRegistry >= 2 ] ] ])
			ifTrue: [
				segments add: (opening
					openSegmentItems: pair second asArray
					header: opener identifier
					newer: opener registry > readerRegistry) ]
			ifFalse: [ segments add: #() ] ].
	self foldInnerFramesOver: wire bytes: bytes budget: budget
]

{ #category : #folding }
GtsV2SealedReader >> clearStopsOver: wire bytes: bytes budget: budget segments: segmentList registry: readerRegistry [
	"The offsets of the clear frames at which the fold of a segment stops (P2-62, P8-33), so that no sealed frame after one is opened. Only a segment of a later registry version than the reader's can hold a frame that stops the fold, so the typed fold runs, with every keys and sealed frame as a frame of an unknown noncritical type, only when such a segment holds a sealed frame."
	| pass |
	(segmentList anySatisfy: [ :pair |
		(pair first opener notNil and: [ pair first opener registry > readerRegistry ]) and: [
			pair second anySatisfy: [ :item | item value frameType = 18 ] ] ]) ifFalse: [ ^ #() ].
	pass := GtsV2WireFindings
		on: bytes
		budget: budget sealedFreshCopy
		held: #()
		trusted: #()
		work: GtsV2WorkBudget unlimited.
	wire
		eventsDo: [ :event |
			pass observe: ((event kind = #frame and: [ event frameType notNil and: [ event frameType between: 17 and: 18 ] ])
				ifTrue: [ self neutral: event ]
				ifFalse: [ event ]) ]
		decodedWhen: [ :event | (event frameType notNil and: [ event frameType between: 17 and: 18 ]) or: [ GtsV2CommitChecks needsDecoded: event ] ].
	pass finishSegment.
	^ pass stopOffsets asSet
]

{ #category : #folding }
GtsV2SealedReader >> foldInnerFramesOver: wire bytes: bytes budget: budget [
	"Step 10 of P8 7.2 for the inner frames that the typed fold of the clear frames judges (terms, bindings, suppression, external, pack declarations and the unsupported values): the read is replayed through a second wire-findings pass in which each opened sealed frame stands as its inner frame (P8 6.7), so that the rules, their state across frames and their order are those of the clear frame of the same type. Only the outcomes at the sealed frames are kept."
	| byOffset substituted |
	byOffset := Dictionary new.
	segments do: [ :frames | frames do: [ :frame | byOffset at: frame offset put: frame ] ].
	(byOffset values anySatisfy: [ :frame | frame isResolved ]) ifFalse: [ ^ self ].
	shadow := GtsV2WireFindings
		on: bytes
		budget: budget sealedFreshCopy
		held: #()
		trusted: #()
		work: GtsV2WorkBudget unlimited.
	substituted := OrderedCollection new.
	wire
		eventsDo: [ :event | shadow observe: (self standIn: event for: byOffset into: substituted) ]
		decodedWhen: [ :event | (event frameType notNil and: [ event frameType between: 17 and: 18 ]) or: [ GtsV2CommitChecks needsDecoded: event ] ].
	shadow finishSegment.
	substituted do: [ :frame | self adopt: shadow outcomeAt: frame ]
]

{ #category : #folding }
GtsV2SealedReader >> standIn: event for: byOffset into: substituted [
	"The event of the clear read that stands for a sealed frame: its inner frame when the inner type is judged by the typed fold, an unknown critical frame when the inner frame is unsupported, and the event itself otherwise."
	| frame inner envelope |
	(event kind = #frame and: [ event frameType notNil and: [ event frameType between: 17 and: 18 ] ]) ifFalse: [ ^ event ].
	frame := byOffset at: event offset ifAbsent: [ nil ].
	(frame notNil and: [ frame isResolved and: [ frame opaqueReason isNil ] ]) ifFalse: [ ^ self neutral: event ].
	inner := frame inner.
	frame isUnsupported
		ifTrue: [ envelope := event frame sealedInnerType: 255 content: #[128] critical: true ]
		ifFalse: [
			(inner innerType between: 10 and: 11) ifTrue: [ ^ self neutral: event ].
			envelope := event frame sealedInnerType: inner frameType content: inner content critical: true ].
	substituted add: frame.
	^ event sealedInnerFrame: envelope decoded: inner payload reader: reader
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
	frame addInnerFindings: ((shadow frameFindingsAt: frame offset) collect: [ :finding |
		finding first = 6
			ifTrue: [ finding copy at: 3 put: { 2. { 2. frame frameType } }; yourself ]
			ifFalse: [ finding ] ]).
	state := shadow wireFoldStateAt: frame offset.
	(state notNil and: [ state first = 3 and: [ frame opaqueReason isNil ] ])
		ifTrue: [ frame opaqueReason: state second ].
	frame rebuilds: (shadow rebuildsAt: frame offset).
	"A depth refusal of the decoded inner payload leaves it unchecked (P8 7.2 DEPTH)."
	((shadow frameFindingsAt: frame offset) anySatisfy: [ :finding | finding first = 20 and: [ finding second = #(2 100) ] ])
		ifTrue: [ frame payloadState: { #unchecked. 2 } ]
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
