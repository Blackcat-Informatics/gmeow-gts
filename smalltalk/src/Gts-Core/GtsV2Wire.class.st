"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2Wire,
	#superclass : #Object,
	#instVars : [ 'bytes', 'walker', 'format', 'generation', 'stopReason',
		'initialBudget', 'firstOpener', 'initialGap', 'initialItemCount', 'initialResyncRefusal', 'firstScanEnd',
		'initialLookahead', 'initialHeldItems', 'dispatchEnd', 'framingWalker', 'depthRefusals', 'references', 'delimitedItems', 'undelimitableEnds' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2Wire class >> inspect: aByteArray [
	^ self inspect: aByteArray budget: GtsV2PayloadBudget new
]

{ #category : #'instance creation' }
GtsV2Wire class >> inspect: aByteArray budget: budget [
	^ self new initializeOn: aByteArray budget: budget
]

{ #category : #initialization }
GtsV2Wire >> initializeOn: aByteArray budget: budget [
	| firstEnd top kind version |
	bytes := aByteArray.
	bytes isEmpty ifTrue: [ format := #empty. ^ self ].
	initialBudget := budget copy.
	initialItemCount := 0.
	firstScanEnd := 1.
	initialHeldItems := Dictionary new.
	walker := GtsV2CborWalker on: bytes.
	framingWalker := initialBudget boundsNesting
		ifTrue: [ GtsV2CborWalker on: bytes depthLimit: GtsV2CborWalker nestingLimit ]
		ifFalse: [ walker ].
	depthRefusals := Dictionary new.
	undelimitableEnds := Dictionary new.
	initialBudget itemLimit = 0 ifTrue: [
		format := #framingError.
		stopReason := 'items_per_read'.
		^ self ].
	[ firstEnd := framingWalker itemEndAt: 1 limit: bytes size + 1 ]
		on: GtsV2FramingError
		do: [ :error |
			format := #framingError.
			stopReason := error messageText.
			stopReason = 'nesting_depth' ifTrue: [
				"The refusal ends the read at that byte: no recovery scan, no later item."
				initialItemCount := 1.
				depthRefusals at: 1 put: error refusedAt.
				^ self ].
			stopReason = 'undelimitable_input' ifTrue: [ initialItemCount := 1 ].
			self recoverFirstBefore: bytes size + 1.
			^ self ].
	initialItemCount := 1.
	dispatchEnd := firstEnd - 1.
	top := walker headAt: 1 limit: firstEnd.
	kind := self recordKind: top limit: firstEnd.
	(kind isNotNil and: [ #(1 5) includes: kind argument ]) ifTrue: [
		version := self unsignedHeadAt: kind end limit: firstEnd.
		format := #unknown.
		version ifNotNil: [
			generation := version argument.
			generation = 2 ifTrue: [
				format := #v2.
				firstOpener := self classifyAt: 1 limit: firstEnd registry: nil framing: nil ].
			generation > 2 ifTrue: [ format := #unsupported ] ].
		(format = #unknown or: [ firstOpener notNil and: [ firstOpener failsFraming ] ])
			ifTrue: [ self recoverFirstBefore: firstEnd ].
		^ self ].
	generation := self legacyGeneration: top limit: firstEnd.
	format := generation
		ifNil: [ #unknown ]
		ifNotNil: [ generation = 1 ifTrue: [ #legacy ] ifFalse: [ #unsupported ] ].
	format = #unknown ifTrue: [ self recoverFirstBefore: firstEnd ].
	^ self
]

{ #category : #dispatching }
GtsV2Wire >> recoverFirstBefore: limit [
	| recovery |
	initialLookahead := self
		scanDecisionFrom: limit
		lookahead: { limit. initialItemCount }
		held: initialHeldItems
		itemLimit: initialBudget itemLimit.
	initialLookahead second >= initialBudget itemLimit ifTrue: [ ^ self ].
	recovery := (self keepsRunFrom: 1 to: limit region: stopReason = 'undelimitable_input' held: initialHeldItems)
		ifTrue: [ GtsV2ResyncScan on: walker from: 1 to: limit budget: initialBudget ].
	recovery ifNil: [ firstScanEnd := limit. ^ self ].
	recovery kind = #resyncRefused ifTrue: [ initialResyncRefusal := recovery. ^ self ].
	recovery offset > 0 ifTrue: [ initialGap := self framingGapFrom: 1 to: recovery offset + 1 ].
	firstOpener := recovery.
	initialItemCount := initialLookahead second.
	initialLookahead := nil.
	initialHeldItems removeAll.
	format := #v2.
	generation := 2.
	stopReason := nil
]

{ #category : #dispatching }
GtsV2Wire >> scanDecisionFrom: start lookahead: frontier held: held itemLimit: itemLimit [
	"Resume framing-only lookahead at its next byte and keep the item count there."
	| count offset end decisionEnd limit finish |
	offset := frontier first.
	count := frontier second.
	end := bytes size + 1.
	decisionEnd := (start + 4096) min: end.
	[ offset < decisionEnd and: [ count < itemLimit ] ] whileTrue: [
		limit := offset = start ifTrue: [ end ] ifFalse: [ decisionEnd ].
		finish := self heldEndAt: offset limit: limit held: held.
		finish isString ifTrue: [ ^ { end. count + 1 } ].
		finish ifNil: [ ^ { (limit = end ifTrue: [ end ] ifFalse: [ offset ]). count } ].
		finish > limit ifTrue: [ ^ { offset. count } ].
		offset := finish.
		count := count + 1 ].
	^ { offset. count }
]

{ #category : #private }
GtsV2Wire >> keptWhole: previous [
	"The item before a lost item, or nil where a read with the access forward does not keep every byte of it, so that no candidate begins in it (P7 3.8)."
	| kept |
	kept := initialBudget keptPrefix.
	^ (kept notNil and: [ previous notNil and: [ previous end - previous offset > kept ] ]) ifFalse: [ previous ]
]

{ #category : #private }
GtsV2Wire >> keepsRunFrom: start to: finish region: isRegion held: held [
	"Whether the read keeps the bytes that the candidates of a lost item need. The access forward keeps a prefix of each item: the lost item must be kept whole, and the end of the item after it, or the byte that proves that item undelimitable, must lie within one kept prefix of its end (P1 6.7, THE ORDER, step 3). A region is scanned as it arrives."
	| kept end |
	kept := initialBudget keptPrefix ifNil: [ ^ true ].
	isRegion ifTrue: [ ^ true ].
	finish - start > kept ifTrue: [ ^ false ].
	finish > bytes size ifTrue: [ ^ true ].
	end := self heldEndAt: finish limit: bytes size + 1 held: held.
	end isInteger ifFalse: [
		end := undelimitableEnds at: finish ifAbsent: [
			(depthRefusals at: finish ifAbsent: [ bytes size ]) + 1 ] ].
	^ end - finish <= kept
]

{ #category : #accessing }
GtsV2Wire >> format [
	^ format
]

{ #category : #accessing }
GtsV2Wire >> generation [
	^ generation
]

{ #category : #accessing }
GtsV2Wire >> delimitedItems [
	"The items the read delimited and counted against items_per_read."
	^ delimitedItems ifNil: [ initialItemCount ]
]

{ #category : #accessing }
GtsV2Wire >> stopReason [
	^ stopReason
]

{ #category : #accessing }
GtsV2Wire >> initialResyncRefusal [
	^ initialResyncRefusal
]

{ #category : #accessing }
GtsV2Wire >> typedWireFindings [
	^ self typedWireFindingsHeld: #() trusted: #()
]

{ #category : #accessing }
GtsV2Wire >> typedWireFindingsHeld: held trusted: trusted [
	^ self typedWireFindingsHeld: held trusted: trusted work: GtsV2WorkBudget unlimited
]

{ #category : #accessing }
GtsV2Wire >> typedWireFindingsHeld: held trusted: trusted work: work [
	^ self typedWireFindingsHeld: held trusted: trusted work: work beforeEvents: [ :found | ]
]

{ #category : #configuring }
GtsV2Wire >> readerGenerations: aCode [
	"1 reads the second generation only, 2 both: a first-generation file is then the legacy reader's."
	aCode = 1 ifTrue: [ self readSecondGenerationOnly ]
]

{ #category : #configuring }
GtsV2Wire >> readSecondGenerationOnly [
	"A reader of the second generation alone meets a first-generation file as one of an unsupported generation (P1)."
	format = #legacy ifTrue: [ format := #unsupported ]
]

{ #category : #accessing }
GtsV2Wire >> typedWireFindingsHeld: held trusted: trusted work: work beforeEvents: aBlock [
	"The findings of the read under the work budget. A debit that its credit cannot cover signals GtsV2BudgetExhausted and the caller's signal signals GtsV2ReadCancelled; the read then has no findings."
	| report |
	report := GtsV2WireFindings on: bytes budget: initialBudget held: held trusted: trusted work: work.
	aBlock value: report.
	self collectFindings: report work: work.
	0 to: report segmentCount - 1 do: [ :ordinal | report verifySignaturesOfSegment: ordinal ].
	work boundary.
	^ report
]

{ #category : #accessing }
GtsV2Wire >> collectFindings: report work: work [
	| repair |
	format = #legacy ifTrue: [
		report markLegacy.
		report finishOpeners.
		work boundary.
		^ report ].
	format = #v2 ifTrue: [
		repair := self eventsDo: [ :event | report observe: event ]
			decodedWhen: [ :event | GtsV2CommitChecks needsDecoded: event ]
			unprotectedTailsDo: [ :offset :length | report tailAt: offset length: length ].
		report finishSegment.
		"A read with the access forward repairs nothing: no repaired and no repair_failed (P7 3.7, R9)."
		report isForward ifFalse: [ repair findings do: [ :finding | report addRepair: finding ] ].
		report finishOpeners.
		work boundary.
		^ report ].
	format = #framingError
		ifTrue: [
			report framingStoppedAt: (stopReason = 'nesting_depth' ifTrue: [ depthRefusals at: 1 ] ifFalse: [ 0 ])
				reason: stopReason ]
		ifFalse: [ report rejectedGeneration: format firstLength: dispatchEnd ].
	initialResyncRefusal ifNotNil: [ report observe: initialResyncRefusal ].
	report finishOpeners.
	work boundary.
	^ report
]

{ #category : #dispatching }
GtsV2Wire >> recordKind: head limit: limit [
	(head major = 4 and: [ head argument ~= 0 ]) ifFalse: [ ^ nil ].
	^ self unsignedHeadAt: head end limit: limit
]

{ #category : #dispatching }
GtsV2Wire >> unsignedHeadAt: start limit: limit [
	| head |
	(start = limit or: [ (bytes at: start) // 32 ~= 0 ]) ifTrue: [ ^ nil ].
	head := walker headAt: start limit: limit.
	^ head
]

{ #category : #dispatching }
GtsV2Wire >> legacyGeneration: head limit: limit [
	| map bodyEnd offset keyEnd value |
	map := head.
	(map major = 6 and: [ map argument = 55799 ]) ifTrue: [
		map := walker headAt: map end limit: limit ].
	map major = 5 ifFalse: [ ^ nil ].
	bodyEnd := map argument ifNil: [ limit - 1 ] ifNotNil: [ limit ].
	offset := map end.
	[ offset < bodyEnd ] whileTrue: [
		keyEnd := walker itemEndAt: offset limit: bodyEnd.
		(self isVersionKeyAt: offset limit: keyEnd) ifTrue: [
			value := self unsignedHeadAt: keyEnd limit: bodyEnd.
			^ value ifNotNil: [ value argument ] ].
		offset := walker itemEndAt: keyEnd limit: bodyEnd ].
	^ nil
]

{ #category : #dispatching }
GtsV2Wire >> isVersionKeyAt: start limit: limit [
	| head found offset chunk size |
	head := walker headAt: start limit: limit.
	head major = 3 ifFalse: [ ^ false ].
	head argument ifNotNil: [
		^ head argument = 1 and: [ (bytes at: head end) = 118 ] ].
	found := false.
	offset := head end.
	[ offset < (limit - 1) ] whileTrue: [
		chunk := walker headAt: offset limit: limit.
		size := chunk argument.
		size > 1 ifTrue: [ ^ false ].
		size = 1 ifTrue: [
			(found or: [ (bytes at: chunk end) ~= 118 ]) ifTrue: [ ^ false ].
			found := true ].
		offset := chunk end + size ].
	^ found
]

{ #category : #enumerating }
GtsV2Wire >> eventsDo: aBlock [
	self eventsDo: aBlock decodedWhen: [ :event | false ]
]

{ #category : #enumerating }
GtsV2Wire >> eventsDo: aBlock retainDecoded: retain [
	self eventsDo: aBlock decodedWhen: [ :event |
		retain and: [ event frameType isNotNil and: [ event frameType between: 1 and: 13 ] ] ]
]

{ #category : #enumerating }
GtsV2Wire >> eventsDo: aBlock decodedWhen: predicate [
	self eventsDo: aBlock decodedWhen: predicate unprotectedTailsDo: [ :offset :length | ]
]

{ #category : #enumerating }
GtsV2Wire >> eventsDo: aBlock decodedWhen: predicate unprotectedTailsDo: report [
	| plan |
	plan := GtsV2ParityRepair on: bytes keepingCopy: false.
	self eventsDo: aBlock decodedWhen: predicate unprotectedTailsDo: report repairing: plan.
	plan finish.
	^ plan
]

{ #category : #enumerating }
GtsV2Wire >> eventsDo: aBlock decodedWhen: predicate unprotectedTailsDo: report repairing: plan [
	self eventsDo: aBlock decodedWhen: predicate unprotectedTailsDo: report repairing: plan budget: initialBudget copy
]

{ #category : #enumerating }
GtsV2Wire >> payloadBudgetAfterEventsDo: aBlock decodedWhen: predicate [
	"The content phase continues from the total after all wire payloads, candidate scans and repairs."
	| budget |
	budget := initialBudget copy.
	self eventsDo: aBlock decodedWhen: predicate unprotectedTailsDo: [ :offset :length | ]
		repairing: (GtsV2ParityRepair on: bytes keepingCopy: false) budget: budget.
	^ budget
]

{ #category : #private }
GtsV2Wire >> eventsDo: aBlock decodedWhen: predicate unprotectedTailsDo: report repairing: plan budget: budget [
	| pending pendingOffsets predecessor closing parity deliver flush refusalAfter pendingRefusal heldForParity emit finishSegment releaseHeld detached lastOrdinary |
	format = #v2 ifFalse: [ ^ self ].
	closing := GtsV2ClosingChecks on: walker.
	parity := GtsV2ParityChecks on: bytes repairing: plan reader: initialBudget registryVersion.
	detached := false.
	releaseHeld := [ heldForParity ifNotNil: [ heldForParity do: aBlock. heldForParity := nil ] ].
	finishSegment := [
		parity finishOpenerLink: false.
		releaseHeld value.
		parity unprotectedTailDo: report.
		plan finishSegmentWith: budget ].
	emit := [ :event |
		parity awaitsOpenerLink
			ifTrue: [
				heldForParity ifNil: [ heldForParity := OrderedCollection new ].
				heldForParity add: event ]
			ifFalse: [
				releaseHeld value.
				aBlock value: event ] ].
	deliver := [ :event :next :afterLocator |
		| effective |
		closing observe: event following: next afterLocator: afterLocator.
		event startsSegment ifTrue: [
			detached := false.
			lastOrdinary := event effectiveIdentifier ifNotNil: [ :digest | digest copy ] ].
		event resumptionAnchor ifNotNil: [ :anchor |
			detached := anchor ~= lastOrdinary.
			predecessor := anchor copy ].
		effective := self finalize: event following: next predecessor: predecessor.
		(event frame notNil and: [ event frame isTransparent not ]) ifTrue: [
			detached ifTrue: [ event markDetached ].
			event effectiveIdentifier ifNotNil: [ :identifier |
				lastOrdinary := identifier copy.
				detached := false ] ].
		parity observe: event predecessor: predecessor.
		plan observe: event.
		effective == predecessor ifFalse: [ predecessor := effective ifNotNil: [ effective copy ] ].
		emit value: event.
		event == refusalAfter ifTrue: [
			emit value: pendingRefusal.
			refusalAfter := nil.
			pendingRefusal := nil ] ].
	flush := [
		pendingOffsets ifNotNil: [ deliver value: pendingOffsets value: pending value: nil ].
		pending ifNotNil: [ deliver value: pending value: nil value: nil ].
		pendingOffsets := nil.
		pending := nil ].
	self scanEventsDo: [ :next |
		pendingOffsets ifNotNil: [
			deliver value: pendingOffsets value: pending value: next.
			pendingOffsets := nil ].
		pending ifNotNil: [
			(pending kind = #offsets and: [ next kind = #locator ])
				ifTrue: [ pendingOffsets := pending ]
				ifFalse: [ deliver value: pending value: next value: nil ] ].
		next startsSegment
			ifTrue: [
				finishSegment value.
				deliver value: next value: nil value: nil.
				pending := nil ]
			ifFalse: [ pending := next ] ]
		limitItems: budget itemLimit
		prepareFrame: [ :event :witness |
			| effective retain wanted |
			effective := (pending ifNotNil: [
				pending resumptionAnchor ifNil: [ pending effectiveIdentifier ] ]) ifNil: [ predecessor ].
			self check: event witness: witness predecessor: effective.
			retain := predicate value: event.
			wanted := references wants: event.
			event checkPayloadWith: budget retainDecoded: (retain or: [ wanted ]) references: references.
			references note: event.
			(wanted and: [ retain not ]) ifTrue: [ event payload keepDecoded: nil ].
			effective ]
		onFramingLoss: [ :offset :previous :finish :scannedThrough :incomplete |
			| start |
			start := (previous notNil and: [ previous framingLink ~= #healed ])
				ifTrue: [ previous offset + 2 ]
				ifFalse: [ offset ].
			start := start max: scannedThrough.
			(incomplete and: [ budget resumesAtParity and: [ parity hasReadableOpener ] ])
				ifTrue: [
					GtsV2ParityCandidate scan: walker resyncFrom: start parityFrom: offset
						checks: parity previous: previous budget: budget ]
				ifFalse: [ GtsV2ResyncScan on: walker from: start to: finish budget: budget ] ]
		onRefusal: [ :retained :refusal |
			refusalAfter := retained.
			pendingRefusal := refusal ].
	flush value.
	finishSegment value
]

{ #category : #repairing }
GtsV2Wire >> parityRepair [
	| plan |
	format = #v2 ifFalse: [ GtsV2FramingError signal: 'repair requires GTS v2 input' ].
	plan := GtsV2ParityRepair on: bytes.
	self eventsDo: [ :event | ] decodedWhen: [ :event | false ]
		unprotectedTailsDo: [ :offset :length | ] repairing: plan.
	plan finish.
	^ plan
]

{ #category : #enumerating }
GtsV2Wire >> scanEventsDo: aBlock limitItems: itemLimit prepareFrame: prepare onFramingLoss: recover onRefusal: report [
	"The block prepare links and checks a frame of a readable segment and answers the predecessor that it used."
	| offset limit count registry finish event previous scannedThrough frontier held refusal framing predecessor used |
	initialGap ifNotNil: [ aBlock value: initialGap copy ].
	previous := firstOpener copy.
	aBlock value: previous.
	initialResyncRefusal ifNotNil: [ aBlock value: initialResyncRefusal copy ].
	offset := firstOpener end + 1.
	registry := previous effectiveIdentifier ifNotNil: [ previous opener registry ].
	framing := previous framingRegistry.
	predecessor := previous framingIdentifier.
	references := GtsV2ReferenceTable readerRegistry: initialBudget registryVersion.
	limit := bytes size + 1.
	count := initialItemCount + (previous scanned ifTrue: [ 1 ] ifFalse: [ 0 ]).
	scannedThrough := firstScanEnd.
	frontier := initialLookahead.
	held := Dictionary new: initialHeldItems size.
	initialHeldItems keysAndValuesDo: [ :start :state | held at: start put: state copy ].
	[ offset < limit ] whileTrue: [
		delimitedItems := count.
		count >= itemLimit ifTrue: [
			aBlock value: (self stopAt: offset reason: 'items_per_read').
			^ self ].
		event := nil.
		refusal := nil.
		[ finish := self endAt: offset limit: limit held: held ]
			on: GtsV2FramingError
			do: [ :error |
				error messageText = 'nesting_depth' ifTrue: [
					"The first item at depth 1025 ends the read at its first byte: no recovery scan."
					aBlock value: ((self stopAt: error refusedAt + 1 reason: error messageText) itemOffset: offset - 1; yourself).
					^ self ].
				(error messageText = 'undelimitable_input' and: [ count + 1 = itemLimit ]) ifTrue: [
					aBlock value: (self stopAt: offset reason: error messageText).
					^ self ].
				event := (self keepsRunFrom: offset to: limit region: error messageText = 'undelimitable_input' held: held) ifTrue: [
					recover valueWithArguments: { offset. self keptWhole: previous. limit. scannedThrough. count + 1 < itemLimit } ].
				(event isNil or: [ #(resyncRefused parityRefused) includes: event kind ]) ifTrue: [
					event ifNotNil: [ aBlock value: event ].
					aBlock value: (self stopAt: offset reason: error messageText).
					^ self ].
				event offset > (offset - 1) ifTrue: [
					aBlock value: (event resumptionAnchor
						ifNil: [ self framingGapFrom: offset to: event offset + 1 ]
						ifNotNil: [
							(GtsV2WireEvent kind: #framingGap from: offset - 1
								to: event offset problem: 'undelimitable_input')
								markParityGap;
								yourself ]) ].
				(error messageText = 'undelimitable_input' or: [ event resumptionAnchor notNil ])
					ifTrue: [ count := count + 1 ].
				finish := event end + 1 ].
		event ifNil: [
			event := self classifyAt: offset limit: finish registry: registry framing: framing.
			used := nil.
			event frame ifNotNil: [
				event segmentRegistry: registry.
				used := prepare value: event value: [
					count + 1 < itemLimit ifTrue: [
						self frameWitnessAt: finish registry: registry reader: initialBudget registryVersion held: held ] ] ].
			event framingFrame ifNotNil: [
				self judge: event linkedTo: used framingPredecessor: predecessor witness: [
					count + 1 < itemLimit ifTrue: [
						self frameWitnessAt: finish registry: framing reader: 1 held: held ] ] ].
			event failsFraming ifTrue: [
				| recovery |
				(frontier isNil or: [ frontier first <= finish ]) ifTrue: [ frontier := { finish. count + 1 } ].
				frontier := self scanDecisionFrom: finish lookahead: frontier held: held itemLimit: itemLimit.
				frontier second < itemLimit ifTrue: [
					recovery := (self keepsRunFrom: offset to: finish region: false held: held) ifTrue: [
						recover valueWithArguments: { offset. self keptWhole: previous. finish. scannedThrough. false } ].
					(recovery notNil and: [ recovery scanned ])
						ifTrue: [
							recovery offset > event offset ifTrue: [
								aBlock value: (self framingGapFrom: offset to: recovery offset + 1) ].
							event := recovery.
							finish := event end + 1.
							count := frontier second ]
						ifFalse: [
							scannedThrough := finish.
							refusal := recovery ] ] ] ].
		event scanned ifTrue: [
			"Keep the count charged for held items. Rewalk their bytes from the recovered opener."
			scannedThrough := event offset + 2.
			frontier := nil.
			held removeAll ].
		event framingIdentifier ifNotNil: [ :identifier | predecessor := identifier ].
		event resumptionAnchor ifNotNil: [ :anchor |
			predecessor := anchor.
			frontier := nil.
			held removeAll ].
		event startsSegment ifTrue: [
			registry := event effectiveIdentifier ifNotNil: [ event opener registry ].
			framing := event framingRegistry.
			predecessor := event framingIdentifier.
			references := GtsV2ReferenceTable readerRegistry: initialBudget registryVersion ].
		aBlock value: event.
		refusal ifNotNil: [ report value: event value: refusal ].
		previous := event.
		offset := finish.
		count := count + 1 ].
	delimitedItems := count
]

{ #category : #enumerating }
GtsV2Wire >> frameWitnessAt: offset registry: registry reader: reader held: held [
	"The frame that can witness the frame before it, as a reader of the given version judges its fields (P1 5.1)."
	| limit finish array code item |
	limit := bytes size + 1.
	offset >= limit ifTrue: [ ^ nil ].
	finish := self heldEndAt: offset limit: limit held: held.
	(finish isNil or: [ finish isString ]) ifTrue: [ ^ nil ].
	array := walker headAt: offset limit: finish.
	code := self recordKind: array limit: finish.
	(array isShortest and: [ array argument = 11 and: [
		code notNil and: [ code isShortest and: [ code argument = 2 ] ] ] ]) ifFalse: [ ^ nil ].
	item := GtsV2Field walker: walker from: offset to: finish.
	^ GtsV2FrameEnvelope read: item registry: registry reader: reader
]

{ #category : #validation }
GtsV2Wire >> judge: event linkedTo: used framingPredecessor: predecessor witness: peek [
	"Test 3 of P1 6.7 for the link of a frame, in the chain that a reader of registry version 1 computes. The chain decides framing and gives nothing to the result. A link that this reader found over the same predecessor holds in it."
	| found |
	found := (used notNil and: [ event link ~= #broken and: [ used = predecessor ] ])
		ifTrue: [ { event link. event effectiveIdentifier } ]
		ifFalse: [ self linkOf: event framingFrame witness: peek predecessor: predecessor ].
	event framingLink: found first identifier: found second.
	found first = #broken ifTrue: [ event framingFailure: true ]
]

{ #category : #validation }
GtsV2Wire >> finalize: event following: next predecessor: predecessor [
	"A scanned opener can remove the item that tentatively witnessed this frame."
	event link = #healed ifTrue: [
		(next isNil or: [ next frame isNil or: [ next offset ~= event end ] ])
			ifTrue: [ ^ self check: event witness: [ nil ] predecessor: predecessor ] ].
	^ event effectiveIdentifier ifNil: [ event startsSegment ifFalse: [ predecessor ] ]
]

{ #category : #enumerating }
GtsV2Wire >> endAt: offset limit: limit held: held [
	| finish |
	held at: offset ifAbsent: [ ^ framingWalker itemEndAt: offset limit: limit ].
	finish := self heldEndAt: offset limit: limit held: held.
	held removeKey: offset.
	finish isString ifTrue: [
		^ GtsV2FramingError new refusedAt: (depthRefusals at: offset ifAbsent: [ nil ]); signal: finish ].
	^ finish ifNil: [ GtsV2FramingError signal: 'torn_tail' ]
]

{ #category : #enumerating }
GtsV2Wire >> heldEndAt: offset limit: limit held: held [
	| state finish |
	state := held at: offset ifAbsentPut: [ framingWalker itemAt: offset ].
	(state isInteger or: [ state isString ]) ifTrue: [ ^ state ].
	finish := [ state endUpTo: limit ]
		on: GtsV2FramingError
		do: [ :error |
			error refusedAt ifNotNil: [ :at | depthRefusals at: offset put: at ].
			error messageText = 'undelimitable_input' ifTrue: [ undelimitableEnds at: offset put: state examinedEnd ].
			error messageText ].
	finish ifNotNil: [ held at: offset put: finish ].
	^ finish
]

{ #category : #classifying }
GtsV2Wire >> framingGapFrom: start to: limit [
	[ walker itemEndAt: start limit: limit ]
		on: GtsV2FramingError
		do: [ :error |
			^ GtsV2WireEvent kind: #framingGap from: start - 1 to: limit - 1 problem: error messageText ].
	GtsV2FramingError signal: 'resync gap begins at a complete item'
]

{ #category : #validation }
GtsV2Wire >> check: event witness: peek predecessor: predecessor [
	| found |
	found := self linkOf: event frame witness: peek predecessor: predecessor.
	event link: found first effectiveIdentifier: found second.
	^ found second ifNil: [ predecessor ]
]

{ #category : #validation }
GtsV2Wire >> linkOf: frame witness: peek predecessor: predecessor [
	"The link state of a frame after its healing test, and its effective identifier (P1 5.1 and 5.2)."
	| computed stored state witness effective |
	computed := frame identifierOn: bytes predecessor: predecessor.
	stored := frame storedIdentifier.
	state := #broken.
	(computed isNotNil and: [ stored isNotNil ]) ifTrue: [
		computed = stored
			ifTrue: [ state := #linked ]
			ifFalse: [
				(frame isTransparent not and: [ (witness := peek value) isNotNil and: [
					witness storedIdentifier isNotNil and: [
						(witness identifierOn: bytes predecessor: computed) = witness storedIdentifier ] ] ])
					ifTrue: [ state := #healed ] ] ].
	effective := frame isTransparent ifFalse: [
		state = #healed ifTrue: [ computed ] ifFalse: [ stored ifNil: [ computed ] ] ].
	^ { state. effective }
]

{ #category : #classifying }
GtsV2Wire >> classifyAt: offset limit: limit registry: registry framing: framing [
	"The item at offset. registry is the version of a segment that this reader reads, and framing that of a segment whose links a reader of registry version 1 checks. Each is nil in any other segment. Framing is judged as the reader of version 1 judges it, for every reader (P1 6.7)."
	| array code kind problem field opener frame framingOpener framingFrame framingFailure unreadableOpenerOffset suppressItem framedType reader |
	reader := initialBudget registryVersion.
	array := walker headAt: offset limit: limit.
	code := self recordKind: array limit: limit.
	kind := #opaque.
	code ifNotNil: [
		kind := #(header frame locator offsets resync) at: code argument ifAbsent: [ #opaque ] ].
	field := GtsV2Field walker: walker from: offset to: limit.
	framedType := kind = #frame ifTrue: [ self frameTypeOf: field ].
	(kind = #header or: [ kind = #resync ])
		ifTrue: [
			opener := GtsV2Opener new.
			[ opener read: field resync: kind = #resync reader: reader ]
				on: GtsV2EnvelopeError
				do: [ :error |
					problem := error messageText.
					unreadableOpenerOffset := opener statedOffset.
					opener := nil ].
			framingOpener := opener ifNil: [ self framingOpenerFrom: field resync: kind = #resync ].
			framingFailure := framingOpener isNil ]
		ifFalse: [
			problem := self itemProblemFor: array code: code kind: kind registry: (framing ifNil: [ 2 ]) reader: 1.
			framingFailure := problem notNil and: [ problem ~= 'unknown_item_kind' ].
			(framing notNil and: [ #(offsets locator) includes: kind ]) ifTrue: [
				framingFailure := framingFailure or: [ GtsV2ClosingChecks framingFailsFor: kind item: field ] ].
			(kind = #frame and: [ problem isNil ]) ifTrue: [
				registry ifNotNil: [ frame := GtsV2FrameEnvelope read: field registry: registry reader: reader ].
				framing ifNotNil: [
					"An envelope that this reader accepts, a reader of version 1 accepts."
					framingFrame := (frame notNil and: [ frame problem isNil ])
						ifTrue: [ frame ]
						ifFalse: [ GtsV2FrameEnvelope read: field registry: framing ].
					framingFailure := framingFrame failsFraming ] ].
			registry
				ifNil: [
					suppressItem := problem isNil and: [ framedType = 7 ].
					kind := #unchecked.
					problem := nil ]
				ifNotNil: [
					problem := self itemProblemFor: array code: code kind: kind registry: registry reader: reader.
					problem
						ifNotNil: [ kind := #opaque ]
						ifNil: [ kind = #opaque ifTrue: [ kind := #snapshotLocator ] ].
					frame ifNotNil: [ problem := frame problem ] ] ].
	^ (GtsV2WireEvent kind: kind from: offset - 1 to: limit - 1 problem: problem)
		opener: opener frame: frame;
		framingOpener: framingOpener frame: framingFrame;
		unreadableOpenerOffset: unreadableOpenerOffset;
		unknownItemKind: (problem = 'unknown_item_kind' ifTrue: [ code argument ]);
		suppressItem: suppressItem == true;
		framedType: framedType;
		framingFailure: framingFailure
]

{ #category : #classifying }
GtsV2Wire >> frameTypeOf: item [
	"The frame type of a frame item, or nil: a frame type is a value only in its one uint form (P1 2.6)."
	^ [ | fields |
		fields := item fields: 11.
		fields next uint.
		fields next uint ] on: GtsV2EnvelopeError do: [ :error | nil ]
]

{ #category : #classifying }
GtsV2Wire >> framingOpenerFrom: field resync: isResync [
	"The opener as a reader of registry version 1 reads it, or nil when it cannot, so that framing is lost (P1 6.7, test 2)."
	^ [ GtsV2Opener new read: field resync: isResync reader: 1 ]
		on: GtsV2EnvelopeError do: [ :error | nil ]
]

{ #category : #parsing }
GtsV2Wire >> itemProblemFor: array code: code kind: kind registry: registry reader: reader [
	"The problem of an item in a segment of registry version registry. A kind that the reader does not hold is unknown only in a segment above its version. A reader of registry version 3 holds the kind 6, snapshot_locator (P1 2.6a)."
	| locator |
	code ifNil: [ ^ 'wrong_type' ].
	(array isShortest and: [ code isShortest ]) ifFalse: [ ^ 'not_deterministic' ].
	(kind = #frame and: [ array argument ~= 11 ]) ifTrue: [ ^ 'wrong_length' ].
	code argument = 0 ifTrue: [ ^ 'unregistered_value' ].
	kind = #opaque ifTrue: [
		locator := code argument = 6 and: [ reader >= 3 ].
		(locator and: [ registry >= 3 ]) ifTrue: [ ^ nil ].
		registry > reader ifTrue: [ ^ 'unknown_item_kind' ].
		^ locator ifTrue: [ 'forbidden_combination' ] ifFalse: [ 'unregistered_value' ] ].
	^ nil
]

{ #category : #classifying }
GtsV2Wire >> stopAt: offset reason: reason [
	^ GtsV2WireEvent kind: #stop from: offset - 1 to: offset - 1 problem: reason
]
