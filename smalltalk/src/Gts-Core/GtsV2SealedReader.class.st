"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedReader,
	#superclass : #Object,
	#instVars : [ 'segments', 'input', 'shadow', 'sealedItems', 'forward' ],
	#category : #'Gts-Core'
}

{ #category : #reading }
GtsV2SealedReader class >> read: bytes segmentKeys: segmentKeys recipientKeys: recipientKeys work: work payloadBudget: payloadBudget registry: readerRegistry forward: isForward [
	"The sealing layer of one read: judge the sealing input under the tag-9 schedule before the file (P8 4.4, P7 2.2), read the wire items of the file, then in item order apply the keys frames and open the sealed frames of each segment (P8 7.2) up to the frame that stops its fold. Answers a GtsV2SealedReader whose segments hold the keys and sealed frames of each segment. readerRegistry is the registry version of the reader: a reader below 2 opens nothing. isForward tells the access forward, which runs the steps of the table STEPS BY ACCESS of P7 3.7 only. Signals GtsV2SealedInputRefused for an invalid input and GtsV2BudgetExhausted or GtsV2ReadCancelled where the work budget ends the read."
	| validated |
	validated := GtsV2SealedInput segmentKeys: segmentKeys recipientKeys: recipientKeys work: work.
	work boundary.
	^ self new
		forward: isForward;
		readBytes: bytes
		input: validated
		work: work
		payloadBudget: payloadBudget
		registry: readerRegistry
]

{ #category : #configuring }
GtsV2SealedReader >> forward: aBoolean [
	forward := aBoolean
]

{ #category : #reading }
GtsV2SealedReader >> readBytes: bytes input: validated work: work payloadBudget: budget registry: readerRegistry [
	| wire failed current segmentList position remaining openings |
	input := validated.
	segments := OrderedCollection new.
	sealedItems := 0.
	failed := Dictionary new.
	budget registryVersion: readerRegistry.
	wire := GtsV2Wire inspect: bytes budget: budget.
	wire format = #v2 ifFalse: [ ^ self ].
	segmentList := OrderedCollection new.
	remaining := wire
		payloadBudgetAfterEventsDo: [ :event |
			(readerRegistry >= 2 and: [ event isSealedItem ]) ifTrue: [ sealedItems := sealedItems + 1 ].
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
		(opener notNil and: [ opener identifier notNil and: [ opener registry >= 2 and: [ readerRegistry >= 2 ] ] ])
			ifTrue: [
				(GtsV2SealedOpening
					input: validated
					work: work
					failedOpenings: failed
					totalBudget: remaining)
					readerRegistry: readerRegistry;
					items: pair second asArray header: opener identifier registry: opener registry;
					yourself ]
			ifFalse: [ nil ] ].
	segments := openings collect: [ :opening | opening ifNil: [ #() ] ifNotNil: [ opening frames ] ].
	(openings anySatisfy: [ :opening | opening notNil and: [ opening holdsSealing ] ])
		ifTrue: [ self open: openings over: wire bytes: bytes budget: budget ]
]

{ #category : #folding }
GtsV2SealedReader >> open: openings over: wire bytes: bytes budget: budget [
	"The step CONTENT over the keys and sealed frames, in item order with the other frames (P7 3.6). The read is replayed through a second wire-findings pass in which each opened sealed frame stands as its inner frame (P8 6.7), so that the rules of step 10 of P8 7.2, their state across frames and their order are those of the clear frame of the same type. That pass also tells where the fold of a segment stops, at a clear or an inner frame, for a type or for a value of a content record (P2-62); no frame after it is applied or opened. Only the outcomes at the sealed frames are kept."
	| substituted segmentIndex position opening |
	shadow := GtsV2WireFindings
		on: bytes
		budget: budget sealedFreshCopy
		held: #()
		trusted: #()
		work: GtsV2WorkBudget unlimited.
	shadow valueRegistry: budget registryVersion.
	shadow forward: forward.
	substituted := OrderedCollection new.
	segmentIndex := 0.
	wire
		eventsDo: [ :event | | frame |
			frame := nil.
			event startsSegment
				ifTrue: [
					segmentIndex := segmentIndex + 1.
					position := 0.
					opening := openings at: segmentIndex ]
				ifFalse: [
					(opening notNil and: [ self counts: event ]) ifTrue: [
						position := position + 1.
						frame := opening openItemAt: position stopped: shadow isFoldStopped ] ].
			shadow observe: (self standIn: event for: frame into: substituted) ]
		decodedWhen: [ :event | (event frameType notNil and: [ event frameType between: 17 and: 18 ]) or: [ GtsV2CommitChecks needsDecoded: event ] ].
	shadow finishSegment.
	shadow addDeclarationConflicts.
	openings do: [ :each | each ifNotNil: [ each judgeMemberIndexesComparing: forward not ] ].
	substituted do: [ :frame | self adopt: shadow outcomeAt: frame ].
	(segments anySatisfy: [ :frames | frames anySatisfy: [ :frame | frame isResolved ] ]) ifFalse: [ shadow := nil ]
]

{ #category : #folding }
GtsV2SealedReader >> standIn: event for: frame into: substituted [
	"The event of the clear read that stands for a sealed frame: its inner frame when the inner type is judged by the typed fold, an unknown critical frame when the inner frame is unsupported, and the event itself otherwise."
	| inner envelope |
	(event kind = #frame and: [ event frameType notNil and: [ event frameType between: 17 and: 18 ] ]) ifFalse: [ ^ event ].
	(frame notNil and: [ frame isResolved and: [ frame opaqueReason isNil ] ]) ifFalse: [ ^ self neutral: event ].
	inner := frame inner.
	frame isUnsupported
		ifTrue: [ envelope := event frame sealedInnerType: 255 content: #[128] critical: true ]
		ifFalse: [
			(inner innerType between: 10 and: 11) ifTrue: [ ^ self neutral: event ].
			envelope := event frame sealedInnerType: inner frameType content: inner content critical: true ].
	substituted add: frame.
	^ event sealedInnerFrame: envelope decoded: inner payload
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
	(shadow frameFindingsAt: frame offset) do: [ :finding |
		"The wire read reports the link, the stored check and the uncommitted tail at the frame itself."
		(#(12 14 17) includes: finding first) ifFalse: [
			frame
				addInnerFinding: (finding first = 6
					ifTrue: [ finding copy at: 3 put: { 2. { 2. frame frameType } }; yourself ]
					ifFalse: [ finding ])
				step: (shadow stepOf: finding) ] ].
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
	"The sealed frame items of the read that are not folded, in a segment of any version and under any opener. A reader of version 1 counts none (P7 1.3 and 3.6, VISIBILITY)."
	^ segments inject: sealedItems into: [ :left :frames |
		left - (frames count: [ :each | each frameType = 18 and: [ each isFolded ] ]) ]
]
