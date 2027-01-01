"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2WireFindings,
	#superclass : #Object,
	#instVars : [ 'fileFindings', 'segmentFindings', 'frameFindings', 'segment', 'positions', 'position', 'currentItem', 'previousItem', 'inputLength', 'itemLimit', 'fileEnd', 'leftOut', 'head', 'lineageOrdinal', 'newerRegistry', 'claimChecks', 'claimSteps', 'committedCounts', 'inputs', 'signatureChecks', 'signatureResults', 'endCommitOffset', 'segmentAuthentication', 'headerIdentifier', 'segmentFrameResults', 'frames', 'anchoredCount', 'anchorLost', 'transparentPositions', 'openers', 'segmentRanges', 'segmentStart', 'segmentCut', 'frameFoldStates', 'foldStopped', 'termChecks', 'termBudget', 'dictionaryInDoubt', 'hiddenTermsBefore', 'work', 'segmentFacts', 'blobFold', 'blobFrames', 'rebuildRecords', 'declarations', 'graphFold', 'graphFrames', 'graphCommitted', 'valueIndex', 'recordFrames', 'identifierLists', 'blobNames', 'unitBodies', 'validCommits', 'segmentOrdinal', 'contents', 'sealedReader', 'readerRegistry', 'indexClaims', 'refusedValues', 'refusedTerms', 'commitLocations', 'legacy', 'stringIndexes', 'allStringIndexes', 'forward', 'profileClaims', 'profileItems', 'loneHeaderEnd', 'summaryEnd' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2WireFindings class >> on: bytes budget: budget held: held trusted: trusted work: work [
	^ self new initializeOn: bytes budget: budget held: held trusted: trusted work: work
]

{ #category : #initialization }
GtsV2WireFindings >> initializeOn: bytes budget: budget held: held trusted: trusted work: aWorkBudget [
	work := aWorkBudget.
	work boundary.
	inputLength := bytes size.
	itemLimit := budget ifNil: [ 0 ] ifNotNil: [ budget itemLimit ].
	termBudget := budget copy.
	openers := GtsV2OpenerResults on: bytes limit: (budget ifNil: [ 0 ] ifNotNil: [ budget readLimit ]).
	budget ifNotNil: [ readerRegistry := budget registryVersion ].
	openers readerRegistry: (budget ifNil: [ 1 ] ifNotNil: [ budget registryVersion ]).
	fileFindings := OrderedCollection new.
	segmentFacts := OrderedCollection new.
	blobFold := GtsV2BlobFold limit: (budget ifNil: [ GtsV2PayloadBudget new ]) rebuiltLimit.
	forward := false.
	profileClaims := Dictionary new.
	blobFrames := OrderedCollection new.
	declarations := OrderedCollection new.
	rebuildRecords := Dictionary new.
	graphFold := GtsV2GraphFold new.
	indexClaims := Dictionary new.
	graphFrames := OrderedCollection new.
	graphCommitted := 0.
	valueIndex := Dictionary new.
	recordFrames := OrderedCollection new.
	identifierLists := OrderedCollection new.
	contents := OrderedCollection new.
	blobNames := Set new.
	validCommits := Set new.
	commitLocations := Dictionary new.
	refusedValues := Set new.
	refusedTerms := OrderedCollection new.
	segmentFindings := OrderedCollection new.
	segmentRanges := OrderedCollection new.
	frameFindings := Dictionary new.
	frameFoldStates := Dictionary new.
	positions := Dictionary new.
	claimSteps := IdentityDictionary new.
	committedCounts := OrderedCollection new.
	inputs := {
		self orderedOffers: trusted
			length: [ :kid | (GtsV2WorkBudget headLengthOf: kid size) + kid size ]
			copy: [ :kid | kid copy ].
		self orderedOffers: held length: [ :entry | self encodedLengthOfHeld: entry ]
			copy: [ :entry | { entry first copy. entry second. entry third copy } ] }.
	signatureChecks := GtsV2SignatureChecks held: (inputs second collect: [ :entry |
		{ GtsHex encode: entry first. entry second. entry third } ]) work: work.
	budget ifNotNil: [ signatureChecks storedLimit: budget sealedStoredLimit ].
	signatureResults := Dictionary new.
	segmentAuthentication := OrderedCollection new.
	segmentFrameResults := OrderedCollection new.
	fileEnd := 4.
	leftOut := 0.
	^ self
]

{ #category : #accessing }
GtsV2WireFindings >> formedTotal [
	"The bytes of front-coded text the read formed and counted against formed_bytes_per_read."
	^ termBudget formedTotal
]

{ #category : #private }
GtsV2WireFindings >> orderedOffers: entries length: lengthBlock copy: copyBlock [
	"Take a caller list entry by entry, debiting each scan before the entry is inspected, then its ordering: R(m) times the sum of the scan charges (P7 2.2, tag 9)."
	| total admitted resource stage |
	resource := GtsV2WorkBudget cryptographicResource.
	stage := GtsV2WorkBudget keyInputValidationStage.
	total := 0.
	admitted := OrderedCollection new.
	entries do: [ :entry |
		| charge |
		charge := 1 + (GtsV2WorkBudget blocks: (lengthBlock value: entry)).
		work debit: resource stage: stage item: 'key_scan' units: charge.
		total := total + charge.
		admitted add: (copyBlock value: entry) ].
	work debit: resource stage: stage item: 'key_order' units: (GtsV2WorkBudget rounds: admitted size) * total.
	^ self orderedSet: admitted
]

{ #category : #private }
GtsV2WireFindings >> encodedLengthOfHeld: entry [
	"The length of the deterministic encoding of the entry { key identifier. algorithm. public key }, from its fields."
	^ 1 + (GtsV2WorkBudget headLengthOf: entry first size) + entry first size
		+ (GtsV2WorkBudget headLengthOf: entry second)
		+ (GtsV2WorkBudget headLengthOf: entry third size) + entry third size
]

{ #category : #accessing }
GtsV2WireFindings >> verificationInputs [
	^ inputs
]

{ #category : #accessing }
GtsV2WireFindings >> signaturesAt: offset [
	^ signatureResults at: offset ifAbsent: [ #() ]
]

{ #category : #accessing }
GtsV2WireFindings >> authenticationAt: ordinal [
	"The authenticity code and the number of authenticated counted frames."
	^ segmentAuthentication at: ordinal + 1
]

{ #category : #private }
GtsV2WireFindings >> orderedSet: values [
	| keyed |
	keyed := values asSet asArray collect: [ :value | { GtsCborWriter encode: value. value } ].
	keyed sort: [ :left :right | (GtsCose compareBytes: left first with: right first) <= 0 ].
	^ keyed collect: [ :entry | entry second ]
]

{ #category : #accessing }
GtsV2WireFindings >> fileFindings [
	^ self ordered: fileFindings
]

{ #category : #accessing }
GtsV2WireFindings >> orderedFindings: findings [
	"The findings in the order of P7 1.4."
	^ self ordered: findings
]

{ #category : #accessing }
GtsV2WireFindings >> segmentFact: key at: ordinal [
	"A fact the wire read observed of a segment: #claimsCanonical or #damagedRegion."
	^ (segmentFacts at: ordinal + 1) at: key
]

{ #category : #accessing }
GtsV2WireFindings >> lastValidCommitAt: ordinal [
	"{ position. effective identifier } of the last valid commit of a segment, or nil when it has none."
	| last |
	commitLocations keysAndValuesDo: [ :identifier :locations |
		locations do: [ :location |
			(location first = ordinal and: [ last isNil or: [ location last > last first ] ])
				ifTrue: [ last := { location last. identifier } ] ] ].
	^ last
]

{ #category : #accessing }
GtsV2WireFindings >> segmentCount [
	"The number of segments that the read opened."
	^ segmentFindings size
]

{ #category : #accessing }
GtsV2WireFindings >> segmentFindingsAt: ordinal [
	^ self ordered: (segmentFindings at: ordinal + 1)
]

{ #category : #accessing }
GtsV2WireFindings >> frameFindingsAt: offset [
	^ self ordered: (frameFindings at: offset ifAbsent: [ #() ]) parity: (positions includesKey: offset)
]

{ #category : #accessing }
GtsV2WireFindings >> committedFramesAt: ordinal [
	^ committedCounts at: ordinal + 1
]

{ #category : #visibility }
GtsV2WireFindings >> openedSuppressFrames [
	"The folded sealed frames that opened to an inner suppress frame, or none when the read opened no sealed frame."
	^ sealedReader ifNil: [ #() ] ifNotNil: [ :reader | reader openedSuppressFrames ]
]

{ #category : #accessing }
GtsV2WireFindings >> unopenedSealedCount [
	^ sealedReader ifNotNil: [ :reader | reader unopenedSealedCount ]
]

{ #category : #ordering }
GtsV2WireFindings >> orderedSealed: sealed with: findings [
	"The findings of the sealing layer for a frame with those of the wire read, in order. The sealing layer judges a frame where the fold reaches it, at step 11 or later; an index claim sits at the step of the index checks, and a violation of the envelope at the step of the items."
	| judged |
	judged := sealed typedFindings asArray.
	judged do: [ :finding |
		finding first = 18 ifTrue: [ claimSteps at: finding put: 19 ].
		(sealed hasEnvelopeFault not and: [ (self stepOf: finding parity: false) < 11 ]) ifTrue: [ claimSteps at: finding put: 11 ] ].
	^ self ordered: findings , judged
]

{ #category : #accessing }
GtsV2WireFindings >> blobFold [
	"The blob fold of the read, which counts the rebuilt bytes."
	^ blobFold
]

{ #category : #accessing }
GtsV2WireFindings >> work [
	"The work budget of the read."
	^ work
]

{ #category : #accessing }
GtsV2WireFindings >> markLegacy [
	"The input is a first-generation file: it has no segment here and no fold, and its result is the legacy reader's."
	legacy := true
]

{ #category : #accessing }
GtsV2WireFindings >> isLegacy [
	^ legacy = true
]

{ #category : #configuring }
GtsV2WireFindings >> forward: aBoolean [
	"Whether the read has the access forward, which runs the steps of the table STEPS BY ACCESS of P7 3.7 only."
	forward := aBoolean.
	blobFold forward: aBoolean.
	openers forward: aBoolean
]

{ #category : #configuring }
GtsV2WireFindings >> profiles: records [
	"The profiles the reader implements as { profile. checks } records (P7 1.1, profiles)."
	profileClaims := Dictionary new.
	records do: [ :record | profileClaims at: record first put: record second ]
]

{ #category : #accessing }
GtsV2WireFindings >> checksRunOf: profile [
	"The number of checks of a profile that the read runs at PROFILE CHECKS, or 0: a profile the reader does not implement is not checked, and the access forward runs the checks of the profile stream only (P7 3.7, P7-31)."
	(forward == true and: [ profile ~= 3 ]) ifTrue: [ ^ 0 ].
	^ profileClaims at: profile ifAbsent: [ 0 ]
]

{ #category : #testing }
GtsV2WireFindings >> isForward [
	^ forward == true
]

{ #category : #accessing }
GtsV2WireFindings >> readerRegistry [
	"The registry version the reader implements."
	^ readerRegistry ifNil: [ 1 ]
]

{ #category : #accessing }
GtsV2WireFindings >> readerRegistry: aVersion [
	readerRegistry := aVersion
]

{ #category : #accessing }
GtsV2WireFindings >> sealedReader: aSealedReader [
	sealedReader := aSealedReader
]

{ #category : #accessing }
GtsV2WireFindings >> sealedFrameAt: ordinal position: aPosition [
	"The sealing layer's frame at a position of a segment, or nil."
	sealedReader ifNil: [ ^ nil ].
	^ (sealedReader segments at: ordinal + 1 ifAbsent: [ #() ])
		detect: [ :each | each position = aPosition ] ifNone: [ nil ]
]

{ #category : #accessing }
GtsV2WireFindings >> frameWireFieldsAt: ordinal [
	"The first seven fields of each P7 frame result, in item order."
	^ (segmentFrameResults at: ordinal + 1) first
]

{ #category : #accessing }
GtsV2WireFindings >> anchoredFramesAt: ordinal [
	^ (segmentFrameResults at: ordinal + 1) second
]

{ #category : #accessing }
GtsV2WireFindings >> transparentFramesAt: ordinal [
	^ (segmentFrameResults at: ordinal + 1) third
]

{ #category : #accessing }
GtsV2WireFindings >> openerFieldsAt: ordinal [
	^ openers at: ordinal
]

{ #category : #accessing }
GtsV2WireFindings >> segmentRangeAt: ordinal [
	"The offset and length of the segment in the input."
	^ segmentRanges at: ordinal + 1
]

{ #category : #accessing }
GtsV2WireFindings >> fileEnd [
	^ fileEnd
]

{ #category : #accessing }
GtsV2WireFindings >> wireFoldStateAt: offset [
	"Nil when the wire checks leave the frame eligible for content processing."
	^ frameFoldStates at: offset ifAbsent: [ nil ]
]

{ #category : #accessing }
GtsV2WireFindings >> wireLeftOut [
	"Items already known to be left out, before completing content processing."
	^ leftOut + self sealedLeftOutAdjustment
]

{ #category : #accessing }
GtsV2WireFindings >> sealedLeftOutAdjustment [
	"The sealing layer decides whether a keys or sealed frame is left out of the fold, which the wire read counted by its own state."
	| adjustment |
	sealedReader ifNil: [ ^ 0 ].
	adjustment := 0.
	sealedReader segments do: [ :frames |
		frames do: [ :frame |
			(frame opaqueReason notNil or: [ frame isResolved or: [ frame isApplied ] ]) ifTrue: [
				| wireOpaque sealedOpaque |
				wireOpaque := ((frameFoldStates at: frame offset ifAbsent: [ #(1) ]) first = 3).
				sealedOpaque := (frame isFolded or: [ frame isApplied ]) not.
				wireOpaque = sealedOpaque ifFalse: [ adjustment := adjustment + (sealedOpaque ifTrue: [ 1 ] ifFalse: [ -1 ]) ] ] ] ].
	^ adjustment
]

{ #category : #observing }
GtsV2WireFindings >> finishOpeners [
	openers finish.
	self foldRecords.
	graphFold := nil.
	self addDeclarationConflicts
]

{ #category : #private }
GtsV2WireFindings >> addDeclarationConflicts [
	"A blob name that two declarations give different lengths: each declaration longer than the shortest is a conflict (P4)."
	| shortest |
	shortest := Dictionary new.
	declarations do: [ :each |
		shortest at: each first put: ((shortest at: each first ifAbsent: [ each second ]) min: each second) ].
	declarations do: [ :each |
		each second = (shortest at: each first) ifFalse: [
			| record |
			record := self positionalCode: 45 reason: nil position: each third count: nil.
			(frameFindings at: each fourth ifAbsentPut: [ OrderedCollection new ]) add: record ] ].
	declarations := OrderedCollection new
]

{ #category : #accessing }
GtsV2WireFindings >> fileResultWithoutSegments [
	segmentFindings ifNotEmpty: [ GtsV2EnvelopeError signal: 'the file result requires segment records' ].
	^ { 2. #(). self fileFindings. #(1). #(1 0). fileEnd. leftOut }
]

{ #category : #observing }
GtsV2WireFindings >> rejectedGeneration: format firstLength: length [
	format = #empty ifTrue: [
		fileFindings add: (self code: 1 reason: nil position: nil offset: nil length: nil count: nil).
		^ self ].
	fileFindings add: (self code: (format = #unsupported ifTrue: [ 3 ] ifFalse: [ 2 ])
		reason: nil position: nil offset: 0 length: length count: nil)
]

{ #category : #observing }
GtsV2WireFindings >> framingStoppedAt: offset reason: reason [
	segmentCut := offset.
	reason = 'items_per_read' ifTrue: [
		fileEnd := 7.
		fileFindings add: (self code: 20 reason: 87 position: nil offset: offset
			length: inputLength - offset count: itemLimit + 1).
		^ self ].
	reason = 'nesting_depth' ifTrue: [
		fileEnd := 7.
		fileFindings add: (self code: 20 reason: 100 position: nil offset: offset length: 1
			count: GtsV2CborWalker nestingLimit + 1).
		^ self ].
	fileEnd := reason = 'torn_tail' ifTrue: [ 5 ] ifFalse: [ 6 ].
	self recordGapAt: offset to: inputLength reason: reason
]

{ #category : #observing }
GtsV2WireFindings >> observe: event [
	| validCommit depthFailure |
	event startsSegment ifTrue: [
		self finishSegmentAt: event offset.
		segmentStart := event offset.
		segmentCut := nil.
		fileEnd := 4.
		foldStopped := false.
		profileItems := nil.
		summaryEnd := 0.
		loneHeaderEnd := (event kind = #header and: [ event offset > 0 and: [ event effectiveIdentifier notNil
			and: [ event end - event offset = 11 and: [ event opener registry = 3 ] ] ] ]) ifTrue: [ event end ].
		termChecks := GtsV2TermChecks new.
		dictionaryInDoubt := false.
		hiddenTermsBefore := 0.
		position := 0.
		segment := OrderedCollection new.
		segmentFindings add: segment.
		segmentFacts add: (Dictionary new
			at: #claimsCanonical put: (event kind = #header and: [ event opener notNil and: [
				event effectiveIdentifier notNil and: [ event opener claimsCanonical ] ] ]);
			at: #damagedRegion put: false;
			at: #profile put: nil;
			at: #profileItems put: nil;
			at: #lineageChecked put: false;
			at: #tail put: nil;
			at: #delimitedSuppress put: 0;
			at: #suppressItems put: 0;
			at: #runStart put: nil;
			yourself).
		blobFrames := OrderedCollection new.
		unitBodies := Set new.
		segmentOrdinal := segmentFacts size - 1.
		stringIndexes := (event opener notNil and: [ event effectiveIdentifier notNil and: [
			event opener registry >= 3 and: [ self readerRegistry >= 3 ] ] ])
			ifTrue: [ GtsV2StringIndexStore segment: segmentOrdinal ].
		stringIndexes ifNotNil: [ (allStringIndexes ifNil: [ allStringIndexes := OrderedCollection new ]) add: stringIndexes ].
		graphFrames := OrderedCollection new.
		contents add: (Dictionary new at: #graph put: graphFrames; at: #blobs put: blobFrames; at: #values put: #(); at: #rebuilds put: Dictionary new; yourself).
		(segmentFacts last at: #claimsCanonical) ifTrue: [ contents last at: #events put: (OrderedCollection with: event) ].
		graphCommitted := 0.
		identifierLists add: OrderedCollection new.
		frames := OrderedCollection new.
		anchoredCount := 0.
		anchorLost := false.
		transparentPositions := OrderedCollection new.
		headerIdentifier := event effectiveIdentifier.
		claimChecks := headerIdentifier ifNotNil: [
			GtsV2CommitChecks openedBy: headerIdentifier reader: self readerRegistry ].
		work boundary.
		self remember: event.
		^ self recordOpener: event ].
	event kind = #stop ifTrue: [ ^ self framingStoppedAt: event offset reason: event problem ].
	(#(parityRefused resyncRefused) includes: event kind) ifTrue: [ ^ self recordRefusal: event ].
	event kind = #framingGap ifTrue: [
		(event problem = 'undelimitable_input' and: [ segmentFacts notEmpty ])
			ifTrue: [ segmentFacts last at: #damagedRegion put: true ].
		self recordGapAt: event offset to: event end reason: event problem.
		event problem = 'torn_tail' ifTrue: [
			segmentCut := event offset.
			^ self ] ].
	segment ifNil: [ ^ self ].
	(#(opaque framingGap) includes: event kind) ifTrue: [ dictionaryInDoubt := true ].
	position := position + 1.
	self remember: event.
	contents last at: #events ifPresent: [ :kept | kept add: event ].
	(event frame notNil and: [ event effectiveIdentifier notNil ]) ifTrue: [
		identifierLists last add: { event effectiveIdentifier. event frameType = 14. event link = #broken } ].
	depthFailure := self settleDepthOf: event.
	event frame
		ifNil: [
			(#(opaque unchecked) includes: event kind) ifTrue: [ leftOut := leftOut + 1 ].
			self recordNonFrame: event ]
		ifNotNil: [ self recordFrame: event ].
	depthFailure ifNotNil: [
		event typedFailure: depthFailure.
		self addMalformed: depthFailure to: event ].
	(event frame notNil and: [ event link = #broken and: [ event frame isTransparent not ] ])
		ifTrue: [ hiddenTermsBefore := termChecks nextId ].
	event frameType = 15 ifTrue: [ self recordIndexClaimOf: event ].
	event frameType = 1 ifTrue: [
		self recordTermsOf: event.
		termChecks markReservedUnreadable ].
	event frameType = 18 ifTrue: [ self recordInnerTermsOf: event ].
	(event frameType notNil and: [ event frameType between: 8 and: 13 ]) ifTrue: [ self recordBlobOf: event ].
	self recordStringIndexOf: event.
	self recordStatePageOf: event.
	self recordMetadataOf: event.
	(event frameType = 6 or: [ event frameType = 7 ]) ifTrue: [ self recordRecordsOf: event ].
	validCommit := claimChecks ifNil: [ false ] ifNotNil: [ self checkClaimsOf: event ].
	validCommit ifTrue: [
		self markGraphFramesCommitted: event ].
	event isSuppressItem ifTrue: [
		segmentFacts last at: #delimitedSuppress put: (segmentFacts last at: #delimitedSuppress) + 1 ].
	(event isFramedSuppress and: [ headerIdentifier notNil ]) ifTrue: [
		segmentFacts last at: #suppressItems put: (segmentFacts last at: #suppressItems) + 1 ].
	self recordProfileItemOf: event valid: validCommit.
	event frame ifNotNil: [ self recordWireFoldStateOf: event ].
	self observeEndAt: event validCommit: validCommit.
	(headerIdentifier notNil and: [ event kind = #frame and: [ event frame isTransparent not ] ]) ifTrue: [
		(segmentFacts last at: #signatureEvents ifAbsentPut: [ OrderedCollection new ])
			add: { GtsV2WireEvent new initializeSignatureFrom: event. position. validCommit } ]
]

{ #category : #'nesting bound' }
GtsV2WireFindings >> settleDepthOf: event [
	"Settle the outcome of a payload that holds an item deeper than the nesting bound, for which the wire read
	recorded a provisional one (P1 6.3a): the refusal stands unless the content record or the typed grammar
	fails first, judged with the final link, the count of the terms before the frame and the state of the
	fold. Answers the reason of that failure, or nil."
	| payload reason |
	(event frame isNil or: [ event payload isNil ]) ifTrue: [ ^ nil ].
	payload := event payload.
	event undoTypedFailure.
	payload followsTarget ifTrue: [ payload followTarget ].
	payload deepBytes ifNil: [ ^ nil ].
	reason := self typedFailureBeforeDepthOf: event.
	reason ifNil: [
		payload refuseDepth.
		^ nil ].
	reason == #closed ifTrue: [ reason := nil ].
	payload failTyped: reason.
	^ reason
]

{ #category : #'nesting bound' }
GtsV2WireFindings >> typedFailureBeforeDepthOf: event [
	"The typed failure that stands before the refusal of a deep item, #closed, or nil. A payload whose typed content is not judged keeps its refusal: a broken link, a malformed envelope, or a stopped fold, which an index frame is judged after."
	(event link = #broken or: [ event problem notNil or: [ foldStopped and: [ event isIndex not ] ] ]) ifTrue: [ ^ nil ].
	(self metadataContentFailureOf: event) ifNotNil: [ :reason | ^ reason ].
	event afterStop: foldStopped.
	^ event typedFailureIn: event payload deepBytes
		before: (GtsV2CborWalker positionOfFirstItemDeeperThan: GtsV2CborWalker nestingLimit in: event payload deepBytes)
		reader: self readerRegistry base: termChecks nextId headerOffset: segmentStart
]

{ #category : #private }
GtsV2WireFindings >> addMalformed: reason to: event [
	self addContentFinding: (self rangedCode: 7 reason: (self malformedReason: reason) event: event count: nil) to: event
]

{ #category : #private }
GtsV2WireFindings >> refusedContentFinding: reason of: event base: base [
	"The finding of a frame whose content record or payload a decoder of the fold refused with the reason. The grammar in the order of the bytes gives the reason that stands (P1 3.1, ORDER OF THE FIELD CHECKS), and a value that only a later registry version can hold gives unsupported_critical (P1 2.7); a rule that the grammar does not judge keeps the reason of the decoder."
	| outcome |
	outcome := (event outcomeIn: event payload decoded before: nil reader: self readerRegistry base: base headerOffset: segmentStart)
		ifNil: [ reason ].
	^ outcome asSymbol = #unsupported_critical
		ifTrue: [ self unsupportedCritical: event frameType ]
		ifFalse: [ self rangedCode: 7 reason: (self malformedReason: outcome) event: event count: nil ]
]

{ #category : #private }
GtsV2WireFindings >> metadataContentFailureOf: event [
	"The rules of a certification or summary frame that need the frame or the segment and come before the payload, or nil: a certification is the item after a header that states registry version 3 and no option (P11 1.1); the interval of a summary lies among the ordinary frames before it and after the interval of the summary admitted last (P5 4.5)."
	event frameType = 20 ifTrue: [
		(position = 1 and: [ event offset = loneHeaderEnd ]) ifFalse: [ ^ 'forbidden_combination' ] ].
	event frameType = 22 ifTrue: [
		^ [ | interval |
			interval := self summaryIntervalOf: event.
			interval first < summaryEnd ifTrue: [ 'unordered_or_repeated' ] ifFalse: [ nil ] ]
			on: GtsV2EnvelopeError do: [ :error | error messageText ] ].
	^ nil
]

{ #category : #private }
GtsV2WireFindings >> summaryIntervalOf: event [
	"{ first. count } of the content record of a summary, whose frames stand among the ordinary frames before it."
	| fields first count ordinary |
	fields := event frame content fields: 2.
	first := fields next uint.
	count := fields next uint.
	ordinary := identifierLists last size - 1.
	(count < 1 or: [ first > ordinary or: [ count > (ordinary - first) ] ]) ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ].
	^ { first. count }
]

{ #category : #private }
GtsV2WireFindings >> recordMetadataOf: event [
	"The content record and the payload of a snapshot, certification, summary or executable frame that the checks before leave readable. A frame with a value that only a later registry version can name is a frame of unknown type (P2-62)."
	| reason |
	((#(19 20 22 24) includes: event frameType) and: [ event frame isRegistry3Metadata and: [ foldStopped not ] ]) ifFalse: [ ^ self ].
	(event problem isNil and: [ event link ~= #broken and: [ event payload state = #verified and: [ event payload decoded notNil ] ] ])
		ifFalse: [ ^ self ].
	reason := (self metadataContentFailureOf: event) ifNil: [
		[ [ [ GtsV2MetadataGrammar check: event frameType content: event frame content bytes: event payload decoded refusedAt: nil
				registry: event segmentRegistry reader: self readerRegistry headerOffset: segmentStart.
			nil ]
			on: GtsV2UnknownContentCode do: [ :unknown |
				^ self addContentFinding: (self unknown: 2 subject: { 2. event frameType }) to: event ] ]
			on: GtsV2FramingError do: [ :error | 'wrong_length' ] ]
			on: GtsV2EnvelopeError do: [ :error | error messageText ] ].
	reason ifNotNil: [ ^ self addMalformed: reason to: event ].
	event frameType = 22 ifTrue: [ summaryEnd := (self summaryIntervalOf: event) sum ]
]

{ #category : #testing }
GtsV2WireFindings >> isFoldStopped [
	"Whether the fold of the current segment has stopped before the next frame."
	^ foldStopped = true
]

{ #category : #observing }
GtsV2WireFindings >> finishSegment [
	self finishSegmentAt: inputLength
]

{ #category : #private }
GtsV2WireFindings >> finishSegmentAt: boundary [
	| segmentEnd |
	segment ifNil: [ ^ self ].
	self foldBlobFrames.
	self resolveGraphFrames.
	segmentEnd := segmentCut ifNil: [ boundary ].
	segmentRanges add: { segmentStart. segmentEnd - segmentStart }.
	segmentFrameResults add: { frames asArray. anchoredCount. transparentPositions asArray }.
	committedCounts add: (claimChecks ifNil: [ 0 ] ifNotNil: [ claimChecks committedFrames ]).
	claimChecks ifNotNil: [
		claimChecks tailOffset ifNotNil: [ :offset |
			segmentFacts last at: #tail put: { claimChecks tailPosition. claimChecks tailFrames }.
			(frameFindings at: offset ifAbsentPut: [ OrderedCollection new ]) add:
				(self positionalCode: 17 reason: nil position: claimChecks tailPosition count: claimChecks tailFrames) ] ].
	segment := nil
]

{ #category : #private }
GtsV2WireFindings >> observeEndAt: event validCommit: validCommit [
	validCommit ifTrue: [
		endCommitOffset := event offset.
		fileEnd := 2.
		^ self ].
	fileEnd <= 2 ifFalse: [ ^ self ].
	event frame
		ifNil: [
			(#(opaque framingGap) includes: event kind) ifTrue: [ fileEnd := 3 ] ]
		ifNotNil: [ :frame |
			(frame isTransparent not and: [ event isIndex not ]) ifTrue: [ fileEnd := 3 ] ]
]

{ #category : #private }
GtsV2WireFindings >> recordWireFoldStateOf: event [
	| findings unsupported state |
	findings := frameFindings at: event offset ifAbsent: [ #() ].
	unsupported := findings anySatisfy: [ :finding | finding first = 6 ].
	state := self wireFoldStateOf: event findings: findings unsupported: unsupported.
	(unsupported or: [ event frameType = 18 and: [
		(self sealedFrameAt: segmentOrdinal position: position) ifNil: [ false ] ifNotNil: [ :frame | frame opaqueReason = 4 ] ] ])
		ifTrue: [ foldStopped := true ].
	state ifNotNil: [
		frameFoldStates at: event offset put: state.
		state first = 3 ifTrue: [ leftOut := leftOut + 1 ] ]
]

{ #category : #private }
GtsV2WireFindings >> recordInnerTermsOf: event [
	"The inner terms frame of an opened sealed frame defines its terms, or reserves their ids when it is not folded, for the clear frames after it (P8 6.7). The sealing layer has its findings."
	| sealed inner content |
	sealed := self sealedFrameAt: segmentOrdinal position: position.
	(sealed notNil and: [ sealed isResolved and: [ sealed inner frameType = 1 ] ]) ifFalse: [ ^ self ].
	inner := event sealedInnerFrame: (event frame sealedInnerType: 1 content: sealed inner content critical: true) decoded: sealed inner payload.
	sealed isFolded ifTrue: [ ^ self recordTermsOf: inner ].
	content := GtsV2TermsContent read: inner frame content expecting: termChecks nextId newer: newerRegistry.
	termChecks reserve: content.
	foldStopped ifFalse: [ graphFrames add: { #reserve. position. (content runs ifNil: [ #() ]) } ]
]

{ #category : #private }
GtsV2WireFindings >> recordTermsOf: event [
	| base terms reason refused termFindings payloadRead |
	base := termChecks nextId.
	terms := GtsV2TermsContent read: event frame content expecting: base newer: newerRegistry.
	termChecks reserve: terms.
	foldStopped ifFalse: [ graphFrames add: { #reserve. position. (terms runs ifNil: [ #() ]) } ].
	(foldStopped or: [ event problem notNil or: [ event link = #broken or: [
		event payload state ~= #verified ] ] ]) ifTrue: [ ^ self ].
	reason := terms problem.
	reason ifNil: [
		[
			| payload |
			payload := GtsV2TermsPayload read: event payload decoded content: terms newer: newerRegistry.
			payloadRead := payload.
			refused := termBudget admitFormed: payload formedCost.
			refused ifNil: [ termFindings := termChecks findingsOf: payload from: base ]
		] on: GtsV2EnvelopeError do: [ :error | reason := error messageText ] ].
	refused ifNotNil: [
		self addContentFinding: (self rangedCode: 20 reason: 90 event: event count: refused) to: event.
		claimChecks observeUnreadableTerms.
		^ self ].
	reason ifNil: [
		graphFrames at: graphFrames size put: { #terms. position. event offset. payloadRead. dictionaryInDoubt. terms isCanonical }.
		frameFoldStates at: event offset put: #(1).
		termFindings do: [ :code |
			(frameFindings at: event offset ifAbsentPut: [ OrderedCollection new ]) add:
				(self positionalCode: code reason: nil position: position count: nil) ].
		^ self ].
	self addContentFinding: (self refusedContentFinding: reason of: event base: base) to: event
]

{ #category : #private }
GtsV2WireFindings >> recordBlobOf: event [
	"The declarations and units of a blob frame (P4), kept for the rebuilds of the segment; a violation is a malformed value."
	| members reason |
	(foldStopped or: [ event problem notNil or: [ event link = #broken or: [
		event payload state ~= #verified ] ] ]) ifTrue: [ ^ self ].
	[ members := GtsV2BlobFold membersOfFrameType: event frameType content: event frame content
		bytes: event payload decoded newer: newerRegistry ]
		on: GtsV2EnvelopeError, GtsV2FramingError, GtsV2UnknownContentCode
		do: [ :error |
			(error isKindOf: GtsV2UnknownContentCode) ifTrue: [
				^ self addContentFinding: (self unsupportedCritical: event frameType) to: event ].
			reason := error messageText ].
	reason ifNotNil: [
		"The commit checks report a malformed pack."
		(event frameType = 13 and: [ claimChecks notNil ]) ifTrue: [ ^ self ].
		^ self addContentFinding: (self refusedContentFinding: reason of: event base: nil) to: event ].
	members do: [ :member |
		(member first between: 1 and: 2) ifTrue: [
			| shared |
			shared := unitBodies like: member fourth ifAbsent: [ unitBodies add: member fourth ].
			member at: 4 put: shared.
			event frameType = 13 ifFalse: [ event payload keepDecoded: shared ] ].
		(#(0 2 3) includes: member first) ifTrue: [
			declarations add: { member second. member third. position. event offset }.
			blobNames add: member second ] ].
	blobFrames add: { position. members. event frameType = 13. event offset. event end - event offset }
]

{ #category : #private }
GtsV2WireFindings >> recordStringIndexOf: event [
	"P5 4.6: admit a string_index that the wire checks leave readable and compare it with the occurrences before it, then retain the occurrence of every ordinary frame, with the unit that a blob, chunk or pack frame decoded."
	| unit blob |
	stringIndexes ifNil: [ ^ self ].
	(event frame notNil and: [ event frame isTransparent not and: [ event effectiveIdentifier notNil ] ]) ifFalse: [ ^ self ].
	(event frame isStringIndex and: [ foldStopped not and: [ event problem isNil and: [
		event link ~= #broken and: [ event payload state = #verified and: [ event payload decoded notNil ] ] ] ] ])
		ifTrue: [ self admitStringIndex: event ].
	blob := blobFrames isEmpty ifFalse: [ blobFrames last ].
	unit := (blob notNil and: [ blob first = position ]) ifTrue: [ { blob third. blob second } ].
	stringIndexes observeType: event frameType unit: unit doubt: dictionaryInDoubt
]

{ #category : #private }
GtsV2WireFindings >> admitStringIndex: event [
	| index |
	index := [ stringIndexes admitAt: position identifier: event effectiveIdentifier
		content: event frame content payload: event payload decoded newer: newerRegistry ]
		on: GtsV2UnknownContentCode, GtsV2EnvelopeError
		do: [ :error |
			(error isKindOf: GtsV2UnknownContentCode)
				ifTrue: [ self addContentFinding: (self unknown: 2 subject: { 2. event frameType }) to: event ]
				ifFalse: [ self addMalformed: error messageText to: event ].
			^ self ].
	(index at: #status) = #contradicted ifTrue: [
		(frameFindings at: event offset ifAbsentPut: [ OrderedCollection new ])
			add: (self indexClaimFinding: 104 at: position) ]
]

{ #category : #private }
GtsV2WireFindings >> recordStatePageOf: event [
	"P7 R11 over a page frame of registry 3 that the checks before it leave readable. A page of a revision that only a later registry version can name is a frame of unknown type (P2-62)."
	| known finding |
	(event frameType = GtsV2StatePageFrame frameType and: [ event frame heldRegistry >= 3 and: [ foldStopped not ] ]) ifFalse: [ ^ self ].
	(event problem isNil and: [ (#(linked healed) includes: event link) and: [ event payload state = #verified ] ]) ifFalse: [ ^ self ].
	known := [ GtsV2StatePageFrame check: event frame content length: event frame payload sealedDecodedLength newer: newerRegistry ]
		on: GtsV2EnvelopeError
		do: [ :error |
			^ self addContentFinding: (self rangedCode: 7 reason: (self malformedReason: error messageText) event: event count: nil) to: event ].
	known ifFalse: [
		finding := self unknown: 2 subject: { 2. event frameType }.
		self addContentFinding: finding to: event ]
]

{ #category : #accessing }
GtsV2WireFindings >> stringIndexesAt: ordinal [
	"The admitted string indexes of a segment with the verdict of the comparison of each, in item order."
	^ (allStringIndexes ifNil: [ #() ]) detect: [ :store | store segment = ordinal ] ifFound: [ :store | store indexes ] ifNone: [ #() ]
]

{ #category : #private }
GtsV2WireFindings >> recordIndexClaimOf: event [
	"The decoded claim of an index frame the read can hold: its statistics and content digest are compared with the labelling of the segment at the end of the read."
	(event problem isNil and: [ (#(linked healed) includes: event link) and: [
		event payload state = #verified and: [ event payload decoded notNil ] ] ]) ifFalse: [ ^ self ].
	[ indexClaims at: event offset put: (GtsCborReader decode: event payload decoded) ]
		on: Error do: [ :error | ]
]

{ #category : #accessing }
GtsV2WireFindings >> indexClaimAt: offset [
	^ indexClaims at: offset ifAbsent: [ nil ]
]

{ #category : #accessing }
GtsV2WireFindings >> indexClaimFinding: reason at: position [
	"An index_claim_failed finding of the closing index, at the step of the index checks."
	| record |
	record := self positionalCode: 18 reason: reason position: position count: nil.
	claimSteps at: record put: 19.
	^ record
]

{ #category : #private }
GtsV2WireFindings >> recordRecordsOf: event [
	"The records of a bindings or suppression frame must be well formed (P3); a violation is a malformed value."
	| reason entries |
	(foldStopped or: [ event problem notNil or: [ event link = #broken or: [
		event payload state ~= #verified ] ] ]) ifTrue: [ ^ self ].
	[ GtsV2RecordsContent checkType: event frameType content: event frame content bytes: event payload decoded.
		entries := GtsV2RecordsContent entriesOfType: event frameType content: event frame content bytes: event payload decoded ]
		on: GtsV2EnvelopeError, GtsV2FramingError
		do: [ :error | reason := (error isKindOf: GtsV2FramingError) ifTrue: [ 'wrong_length' ] ifFalse: [ error messageText ] ].
	reason ifNotNil: [
		^ self addContentFinding: (self refusedContentFinding: reason of: event base: nil) to: event ].
	headerIdentifier ifNil: [ ^ self ].
	graphFrames add: { #records. (recordFrames add: { segmentOrdinal. position. entries. termChecks nextId.
		hiddenTermsBefore. dictionaryInDoubt. event offset }) }
]

{ #category : #private }
GtsV2WireFindings >> markGraphFramesCommitted: event [
	"A valid commit lifts the hidden term prefix of every graph frame before it; a read with the access forward holds the rows as it decided them (P3-117)."
	(event payload state = #verified and: [ event effectiveIdentifier notNil ]) ifTrue: [
		validCommits add: event effectiveIdentifier.
		(commitLocations at: event effectiveIdentifier ifAbsentPut: [ OrderedCollection new ]) add: { segmentOrdinal. position } ].
	forward ifFalse: [
		graphCommitted + 1 to: graphFrames size do: [ :index |
			| entry |
			entry := graphFrames at: index.
			entry first = #rows ifTrue: [ entry at: 6 put: 0 ].
			entry first = #records ifTrue: [ entry second at: 5 put: 0 ] ] ].
	graphCommitted := graphFrames size
]

{ #category : #private }
GtsV2WireFindings >> indexValues: values [
	"Remember the first declaration and the first verified rebuild of each value, in file order."
	values do: [ :value |
		| entry |
		value fourth first = 3 ifTrue: [ refusedValues add: { value first. value second } ].
		entry := valueIndex at: { value first. value second } ifAbsentPut: [ Array new: 2 ].
		entry first ifNil: [ entry at: 1 put: { segmentOrdinal. value third } ].
		(entry second isNil and: [ value fourth first = 1 ]) ifTrue: [
			entry at: 2 put: { segmentOrdinal. value third. (ByteArray streamContents: [ :stream |
				value fourth fourth do: [ :part | stream nextPutAll: part ] ]) } ] ]
]

{ #category : #private }
GtsV2WireFindings >> valueBlockAt: position [
	"The rebuilt octets of a value as the frame at a position of this segment sees them: nil where declared and not rebuilt, #absent where nothing before declares it."
	^ [ :digest :length |
		| entry |
		entry := valueIndex at: { digest. length } ifAbsent: [ nil ].
		(entry isNil or: [ (self isBefore: entry first position: position) not ])
			ifTrue: [ #absent ]
			ifFalse: [
				(entry second notNil and: [ self isBefore: entry second position: position ])
					ifTrue: [ entry second third ]
					ifFalse: [ nil ] ] ]
]

{ #category : #private }
GtsV2WireFindings >> isBefore: location position: position [
	^ location first < segmentOrdinal or: [ location first = segmentOrdinal and: [ location second < position ] ]
]

{ #category : #private }
GtsV2WireFindings >> resolveGraphFrames [
	"Resolve the terms and rows of the segment, in item order, and keep its lines and records for the read."
	| terms |
	headerIdentifier ifNil: [ ^ self ].
	terms := graphFold termsOf: segmentOrdinal.
	graphFrames do: [ :entry |
		entry first = #reserve ifTrue: [ terms reserve: entry third ].
		entry first = #terms ifTrue: [ self resolveTermsFrame: entry in: terms ].
		entry first = #rows ifTrue: [ self resolveRowsFrame: entry in: terms ] ].
	graphFrames := OrderedCollection new
]

{ #category : #private }
GtsV2WireFindings >> resolveRowsFrame: entry in: terms [
	| result |
	result := terms resolveRows: (entry at: 3) type: (entry at: 2) hiddenBefore: (entry at: 6) inDoubt: (entry at: 7).
	result first do: [ :row | graphFold addRow: row ].
	result second do: [ :problem |
		(frameFindings at: (entry at: 5) ifAbsentPut: [ OrderedCollection new ]) add:
			(self positionalCode: (problem caseOf: { [ #forward ] -> [ 22 ]. [ #opaque ] -> [ 25 ]. [ #position ] -> [ 23 ] })
				reason: nil position: (entry at: 4) count: nil) ]
]

{ #category : #private }
GtsV2WireFindings >> resolveTermsFrame: entry in: terms [
	| result block unrebuilt |
	block := self valueBlockAt: (entry at: 2).
	unrebuilt := OrderedCollection new.
	result := terms addPayload: (entry at: 4) values: [ :digest :length |
			| octets |
			octets := block value: digest value: length.
			octets ifNil: [ unrebuilt add: { digest. length } ].
			octets ]
		inDoubt: (entry at: 5) canonical: (entry at: 6).
	(unrebuilt anySatisfy: [ :reference | refusedValues includes: reference ])
		ifTrue: [ refusedTerms add: { segmentOrdinal. entry second } ].
	result second do: [ :reference |
		(graphFold noteMissingValue: reference) ifTrue: [
			(frameFindings at: (entry at: 3) ifAbsentPut: [ OrderedCollection new ]) add:
				(self positionalCode: 19 reason: 26 position: (entry at: 2) count: nil) ] ].
	result first do: [ :problem |
		(frameFindings at: (entry at: 3) ifAbsentPut: [ OrderedCollection new ]) add:
			(self positionalCode: (problem caseOf: { [ #ill ] -> [ 24 ]. [ #forward ] -> [ 22 ]. [ #position ] -> [ 23 ] })
				reason: nil position: (entry at: 2) count: nil) ].
	result third = false ifTrue: [
		(frameFindings at: (entry at: 3) ifAbsentPut: [ OrderedCollection new ]) add:
			(self positionalCode: 21 reason: nil position: (entry at: 2) count: nil) ]
]

{ #category : #private }
GtsV2WireFindings >> stateAvailable: identifier [
	"A state exists for a valid commit when the fold up to it holds no term whose value the rebuild refused (P3, state_unavailable)."
	^ (self stateCommitOf: identifier) notNil
]

{ #category : #private }
GtsV2WireFindings >> isEligibleCommit: commit [
	"Whether a commit { ordinal. position } can name a graph state: its segment has a run, no segment of the run before it and no frame of its own segment up to it is one the fold leaves opaque, and the fold up to it holds no refused term."
	| start |
	start := self runStartAt: commit first.
	start ifNil: [ ^ false ].
	(self isStateCommit: commit) ifFalse: [ ^ false ].
	start to: commit first - 1 do: [ :ordinal |
		(self firstOpaqueFrameAt: ordinal) ifNotNil: [ ^ false ] ].
	^ (self firstOpaqueFrameAt: commit first) ifNil: [ true ] ifNotNil: [ :first | commit last < first ]
]

{ #category : #private }
GtsV2WireFindings >> firstOpaqueFrameAt: ordinal [
	"The position of the first frame of a segment, transparent frames apart, whose fold state is opaque (P7, the fold state of a frame), or nil."
	| facts |
	facts := segmentFacts at: ordinal + 1.
	^ facts at: #firstOpaque ifAbsent: [
		| found transparent |
		transparent := (self transparentFramesAt: ordinal) asSet.
		found := ((self frameWireFieldsAt: ordinal) detect: [ :fields |
			(transparent includes: fields first) not and: [ (self foldStateOfFrame: fields at: ordinal) first = 3 ] ] ifNone: [ nil ])
			ifNotNil: [ :fields | fields first ].
		facts at: #firstOpaque put: found.
		found ]
]

{ #category : #private }
GtsV2WireFindings >> foldStateOfFrame: fields at: ordinal [
	"The fold state of a frame of the P7 result, a sealed or keys frame as the sealing layer judged it."
	| sealed |
	sealed := self sealedFrameAt: ordinal position: fields first.
	sealed ifNil: [ ^ (self wireFoldStateAt: fields second) ifNil: [ #(1) ] ].
	(sealed opaqueReason isNil and: [ sealed isResolved not and: [ sealed isApplied not ] ]) ifTrue: [
		^ (self wireFoldStateAt: fields second) ifNil: [ #(1) ] ].
	^ (sealed isFolded or: [ sealed isApplied ]) ifTrue: [ #(1) ] ifFalse: [ { 3. sealed opaqueReason } ]
]

{ #category : #private }
GtsV2WireFindings >> isStateCommit: commit [
	"Whether the fold up to a commit { ordinal. position } holds no term whose value the rebuild refused."
	^ refusedTerms noneSatisfy: [ :term |
		term first < commit first or: [ term first = commit first and: [ term second < commit second ] ] ]
]

{ #category : #accessing }
GtsV2WireFindings >> stateCommitOf: identifier [
	"The first commit { ordinal. position } that names the graph state of an identifier in a segment with a run, or nil when no state exists (PF-container 3, the state of an export)."
	^ (commitLocations at: identifier ifAbsent: [ ^ nil ]) detect: [ :commit | self isEligibleCommit: commit ] ifNone: [ nil ]
]

{ #category : #private }
GtsV2WireFindings >> recordFoldFound [
	"The findings of the bindings and suppression records of the read against its final graph (P3), as { ordinal. position. code. reason }."
	| dictionaries holders frameIds commitIds scope |
	recordFrames isEmpty ifTrue: [ ^ #() ].
	dictionaries := Dictionary new.
	holders := Dictionary new.
	frameIds := Set new.
	commitIds := Set new.
	identifierLists doWithIndex: [ :list :index |
		| ordinal |
		ordinal := index - 1.
		(graphFold hasSegment: ordinal) ifTrue: [
			dictionaries at: ordinal put: (graphFold termsOf: ordinal).
			list do: [ :each |
				frameIds add: each first.
				each second ifTrue: [ commitIds add: each first ].
				each third ifFalse: [
					| owners |
					owners := holders at: each first ifAbsentPut: [ OrderedCollection new ].
					(owners size < 2 and: [ owners isEmpty or: [ owners last ~= ordinal ] ]) ifTrue: [ owners add: ordinal ] ] ] ] ].
	scope := Dictionary new.
	scope at: #dictionaries put: dictionaries; at: #holders put: holders; at: #blobs put: blobNames;
		at: #frames put: frameIds; at: #commits put: commitIds;
		at: #state put: [ :identifier | self stateAvailable: identifier ].
	^ GtsV2RecordFold fold: recordFrames over: graphFold scope: scope
]

{ #category : #private }
GtsV2WireFindings >> foldRecords [
	"Resolve the bindings and suppression records of the read against its final graph (P3). Where the read opened sealed frames the graph is that of the replay in which each stands as its inner frame (P8 6.7)."
	| subject |
	subject := self labellingSubject.
	subject recordFoldFound do: [ :each |
		| frame offset |
		frame := subject retainedRecordFrames detect: [ :candidate | candidate first = each first and: [ candidate second = each second ] ].
		offset := frame seventh.
		(frameFindings at: offset ifAbsentPut: [ OrderedCollection new ]) add:
			(self positionalCode: each third reason: each fourth position: each second count: nil) ]
]

{ #category : #private }
GtsV2WireFindings >> foldBlobFrames [
	| result |
	blobFrames isEmpty ifTrue: [ ^ self ].
	result := blobFold foldSegment: (blobFrames collect: [ :frame | { frame first. frame second. frame third } ]).
	self indexValues: (result at: #values).
	contents last at: #values put: (result at: #values); at: #rebuilds put: result.
	blobFrames do: [ :frame |
		| entry |
		entry := result at: frame first ifAbsent: [ nil ].
		entry ifNotNil: [
			rebuildRecords at: frame fourth put: (entry first collect: [ :record |
				{ self option: record first.
					record second = 1
						ifTrue: [ #(1) ]
						ifFalse: [
							record second = 3
								ifTrue: [ #(3) ]
								ifFalse: [ record second = 4 ifTrue: [ #(4) ] ifFalse: [ { 2. record third } ] ] ] } ]) asArray.
			entry second do: [ :found | self addBlobFinding: found of: frame ] ] ].
	(result at: #unreferenced) do: [ :at |
		| frame record |
		frame := blobFrames detect: [ :each | each first = at ].
		record := self positionalCode: 44 reason: nil position: at count: nil.
		claimSteps at: record put: 14.
		(frameFindings at: frame fourth ifAbsentPut: [ OrderedCollection new ]) add: record ].
	blobFrames := OrderedCollection new
]

{ #category : #private }
GtsV2WireFindings >> addBlobFinding: found of: frame [
	"found is { code. reason. count } of a blob rebuild or unit; frame is { position. members. pack. offset. length }."
	| record |
	record := (#(13 20) includes: found first)
		ifTrue: [ self code: found first reason: found second position: frame first offset: frame fourth length: frame fifth count: found third ]
		ifFalse: [ self positionalCode: found first reason: found second position: frame first count: nil ].
	found first = 20 ifTrue: [ claimSteps at: record put: 14 ].
	(found first = 19) ifTrue: [ claimSteps at: record put: 11 ].
	(frameFindings at: frame fourth ifAbsentPut: [ OrderedCollection new ]) add: record
]

{ #category : #accessing }
GtsV2WireFindings >> rebuildsAt: offset [
	"The rebuild records of the declarations of the frame at an offset."
	^ rebuildRecords at: offset ifAbsent: [ #() ]
]

{ #category : #private }
GtsV2WireFindings >> addContentFinding: finding to: event [
	claimSteps at: finding put: 11.
	(frameFindings at: event offset ifAbsentPut: [ OrderedCollection new ]) add: finding
]

{ #category : #private }
GtsV2WireFindings >> wireFoldStateOf: event findings: findings unsupported: unsupported [
	| payload |
	(event frameType = 16 and: [ event hasUnknownParityGeometry not ]) ifTrue: [ ^ #(2) ].
	(findings anySatisfy: [ :finding | finding first = 7 ]) ifTrue: [ ^ #(3 2) ].
	(event link = #broken and: [ event frame isTransparent not ]) ifTrue: [ ^ #(3 6) ].
	foldStopped ifTrue: [ ^ #(3 5) ].
	payload := event payload.
	payload state = #damaged ifTrue: [ ^ #(3 1) ].
	unsupported ifTrue: [ ^ #(3 4) ].
	payload state = #unchecked ifTrue: [
		^ payload reason = 'unknown_codec' ifTrue: [ #(3 8) ] ifFalse: [ #(3 7) ] ].
	(findings anySatisfy: [ :finding | finding first = 20 and: [ finding second second = 90 ] ])
		ifTrue: [ ^ #(3 7) ].
	(event hasUnknownParityGeometry or: [ findings anySatisfy: [ :finding |
		finding first = 5 and: [ finding second second = 2 ] ] ]) ifTrue: [ ^ #(3 3) ].
	(event frameType = 14 or: [ event isIndex or: [ event frame notNil and: [ event frame isRegistry3Metadata ] ] ]) ifTrue: [ ^ #(2) ].
	^ nil
]

{ #category : #private }
GtsV2WireFindings >> checkClaimsOf: event [
	(event kind = #framingGap and: [ event problem = 'undelimitable_input' ]) ifTrue: [
		claimChecks observeDamagedRegion.
		^ false ].
	claimChecks foldStopped: foldStopped.
	^ claimChecks observe: event rowsDo: [ :columns | self recordRowsOf: event columns: columns ]
		classifiedFindingsDo: [ :code :reason :at :count |
		| record |
		record := code caseOf: {
			[ #commit_count_mismatch ] -> [ self positionalCode: 15 reason: nil position: at count: count ].
			[ #commit_root_mismatch ] -> [ self positionalCode: 16 reason: nil position: at count: nil ].
			[ #index_claim_failed ] -> [
				| reasonCode |
				reasonCode := #('index_head' 'index_root' 'index_offsets' 'index_digest'
					'index_members' 'index_directory' 'index_locator') indexOf: reason.
				self positionalCode: 18 reason: reasonCode + 16 position: at count: nil ].
			[ #malformed_value ] -> [
				event isIndex
					ifTrue: [ self rangedCode: 7 reason: (self malformedReason: reason) event: event count: nil ]
					ifFalse: [ self refusedContentFinding: reason of: event base: nil ] ].
			[ #declared_order_violated ] -> [
				self positionalCode: 21 reason: nil position: at count: nil ].
			[ #unsupported_critical ] -> [ self unsupportedCritical: event frameType ].
			[ #damaged_frame ] -> [
				self rangedCode: 13 reason: 12 event: event count: nil ] }.
		(code = #malformed_value or: [ code = #unsupported_critical ]) ifTrue: [ claimSteps at: record put: 11 ].
		code = #damaged_frame ifTrue: [ claimSteps at: record put: 14 ].
		code = #index_claim_failed ifTrue: [ claimSteps at: record put: 19 ].
		(frameFindings at: event offset ifAbsentPut: [ OrderedCollection new ]) add: record ]
]

{ #category : #private }
GtsV2WireFindings >> recordRowsOf: event columns: columns [
	"The rows of a frame are resolved when the segment ends, against its dictionary, with the hidden prefix a later valid commit lifts."
	foldStopped ifTrue: [ ^ self ].
	graphFrames add: { #rows. event frameType. columns. position. event offset. hiddenTermsBefore. dictionaryInDoubt }
]

{ #category : #private }
GtsV2WireFindings >> verifySignaturesOfSegment: ordinal [
	"R20 uses the original signature fields and the link decision of each completed frame."
	| authentication opener facts events |
	ordinal < segmentAuthentication size ifTrue: [ ^ self ].
	work boundary.
	authentication := GtsV2Authentication trusted: inputs first.
	opener := (self openerFieldsAt: ordinal) second.
	facts := segmentFacts at: ordinal + 1.
	events := facts removeKey: #signatureEvents ifAbsent: [ #() ].
	events do: [ :each |
		self checkSignaturesOf: each first position: each second validCommit: each third
			header: opener second authentication: authentication ].
	segmentAuthentication add: authentication summaryFields.
	facts at: #authenticatedOffsets put: authentication authenticatedOffsets
]

{ #category : #private }
GtsV2WireFindings >> checkSignaturesOf: event position: itemPosition validCommit: validCommit header: header authentication: authentication [
	| results |
	authentication observe: event validCommit: validCommit.
	signatureChecks event: event header: header resultsDo: [ :algorithm :kid :status :reason |
		| statusCode reasonCode coverage |
		statusCode := #('valid' 'invalid' 'unverified') indexOf: status.
		reasonCode := reason ifNotNil: [ self signatureReason: reason ].
		coverage := authentication coverageFieldsFor: status keyId: kid.
		(fileEnd = 2 and: [ event offset = endCommitOffset and: [ coverage third ] ]) ifTrue: [ fileEnd := 1 ].
		results ifNil: [ results := OrderedCollection new ].
		results add: { statusCode. self option: reasonCode. algorithm. kid }, coverage.
		reasonCode ifNotNil: [
			(frameFindings at: event offset ifAbsentPut: [ OrderedCollection new ]) add:
				{ statusCode = 2 ifTrue: [ 40 ] ifFalse: [ 41 ].
					{ 2. reasonCode }. { 2. { 3. algorithm } }. { 2. itemPosition }. #(1). #(1). #(1) } ] ].
	results ifNotNil: [ signatureResults at: event offset put: results asArray ]
]

{ #category : #private }
GtsV2WireFindings >> signatureReason: reason [
	| index |
	index := #('unknown_signature_algorithm' 'key_not_held' 'key_mismatch' 'value_length'
		'non_canonical_scalar' 'small_order_key' 'small_order_nonce' 'equation_failed'
		'composite_classical_failed' 'composite_post_quantum_failed') indexOf: reason.
	index = 0 ifTrue: [ GtsV2EnvelopeError signal: 'unknown signature outcome' ].
	^ index <= 2 ifTrue: [ index + 52 ] ifFalse: [ index + 54 ]
]

{ #category : #private }
GtsV2WireFindings >> recordOpener: event [
	self recordOpenerFindings: event.
	self noteRunStartOf: event
]

{ #category : #private }
GtsV2WireFindings >> noteRunStartOf: event [
	"The first segment of the run that a segment belongs to (P3): its own ordinal when the opener names an identifier and is a resync item or declares no lineage, the run start of the segment before it when its lineage is checked, and none otherwise."
	| ordinal start |
	event effectiveIdentifier ifNil: [ ^ self ].
	ordinal := segmentFacts size - 1.
	start := (event kind = #resync or: [ event opener lineage isNil ])
		ifTrue: [ ordinal ]
		ifFalse: [ (self lineageCheckedAt: ordinal) ifTrue: [ ordinal > 0 ifTrue: [ self runStartAt: ordinal - 1 ] ] ].
	segmentFacts last at: #runStart put: start
]

{ #category : #accessing }
GtsV2WireFindings >> runStartAt: ordinal [
	"The first file ordinal of the run of a segment, or nil when the segment has no run."
	^ (segmentFacts at: ordinal + 1) at: #runStart
]

{ #category : #private }
GtsV2WireFindings >> recordOpenerFindings: event [
	| previousHead previousOrdinal lineage mismatched |
	openers observe: event.
	previousHead := head.
	previousOrdinal := lineageOrdinal.
	head := event effectiveIdentifier.
	lineageOrdinal := nil.
	newerRegistry := false.
	event opener ifNil: [ self recordProblem: event into: segment. ^ self ].
	newerRegistry := event opener registry > self readerRegistry.
	newerRegistry ifTrue: [
		segment add: (self positionalCode: 4 reason: nil position: nil count: nil) ].
	head ifNotNil: [
		event opener profile ifNotNil: [ :profile |
			(self checksRunOf: profile) = 0
				ifTrue: [ segment add: { 48. #(1). { 2. { 4. profile. #(1) } }. #(1). #(1). #(1). #(1) } ]
				ifFalse: [ self beginProfile: profile of: event ] ] ].
	lineage := event opener lineage.
	lineage ifNil: [
		segmentFindings size > 1 ifTrue: [
			segment add: (self positionalCode: 42 reason: nil position: nil count: nil) ].
		^ self ].
	head ifNil: [ ^ self ].
	lineageOrdinal := lineage second.
	mismatched := false.
	(previousHead notNil and: [ lineage first ~= previousHead ]) ifTrue: [
		mismatched := true.
		segment add: (self positionalCode: 43 reason: 55 position: nil count: nil) ].
	(segmentFindings size = 1 or: [ previousOrdinal notNil and: [ lineageOrdinal ~= (previousOrdinal + 1) ] ]) ifTrue: [
		mismatched := true.
		segment add: (self positionalCode: 43 reason: 56 position: nil count: nil) ].
	"The lineage of a segment is checked when it names a head of the readable segment before it and agrees (P1, the header)."
	segmentFacts last at: #lineageChecked put: (mismatched not and: [ previousHead notNil and: [ segmentFindings size > 1 ] ])
]

{ #category : #private }
GtsV2WireFindings >> beginProfile: profile of: event [
	"The opener of a segment that declares a profile whose checks run: the segment keeps the items its checks judge, the opener first."
	segmentFacts last at: #profile put: profile.
	profileItems := OrderedCollection new.
	segmentFacts last at: #profileItems put: profileItems.
	profileItems add: (GtsV2ProfileItem of: event position: 0 validCommit: false)
]

{ #category : #private }
GtsV2WireFindings >> recordProfileItemOf: event valid: validCommit [
	"The items that stand in the stream of P5, which is what the profile checks judge: frames, opaque items and damaged regions."
	profileItems ifNil: [ ^ self ].
	(event frame notNil or: [ event kind = #opaque or: [
		event kind = #framingGap and: [ event problem = 'undelimitable_input' ] ] ]) ifFalse: [ ^ self ].
	profileItems add: (GtsV2ProfileItem of: event position: position validCommit: validCommit)
]

{ #category : #accessing }
GtsV2WireFindings >> profileOf: ordinal [
	"The profile of a segment whose declared profile the reader checks, or nil."
	^ (segmentFacts at: ordinal + 1) at: #profile
]

{ #category : #accessing }
GtsV2WireFindings >> profileItemsAt: ordinal [
	"The items of a segment that its profile checks judge, in item order with the opener first."
	^ (segmentFacts at: ordinal + 1) at: #profileItems
]

{ #category : #accessing }
GtsV2WireFindings >> delimitedSuppressAt: ordinal [
	"The number of suppress frame items of a segment whose header is not readable: delimited and never folded."
	^ (segmentFacts at: ordinal + 1) at: #delimitedSuppress
]

{ #category : #accessing }
GtsV2WireFindings >> suppressItemCount [
	"The suppress frame items of the segments whose header is readable and names an identifier, counted for PF-container check 1; the items that follow another header are delimited and never folded."
	^ segmentFacts inject: 0 into: [ :sum :facts | sum + (facts at: #suppressItems) ]
]

{ #category : #accessing }
GtsV2WireFindings >> lineageCheckedAt: ordinal [
	"Whether the lineage of a segment names the head of the segment before it and agrees with it (P1, the header)."
	^ (segmentFacts at: ordinal + 1) at: #lineageChecked
]

{ #category : #accessing }
GtsV2WireFindings >> uncommittedTailAt: ordinal [
	"The position of the first frame of the uncommitted tail of a segment and its number of frames, or nil."
	^ (segmentFacts at: ordinal + 1) at: #tail
]

{ #category : #private }
GtsV2WireFindings >> recordNonFrame: event [
	event unknownItemKind
		ifNil: [ self recordProblem: event into: segment ]
		ifNotNil: [ :kind | segment add: (self unknown: 84 subject: { 5. kind }) ].
	event closingClaimFailure ifNotNil: [ :reason |
		segment add: (self positionalCode: 18 reason: (reason = 'index_offsets' ifTrue: [ 19 ] ifFalse: [ 23 ])
			position: position count: nil) ]
]

{ #category : #private }
GtsV2WireFindings >> recordFrame: event [
	| records |
	self recordFrameWireFields: event.
	event effectiveIdentifier ifNotNil: [ :identifier | head := identifier ].
	records := OrderedCollection new.
	event frameType = 16
		ifTrue: [ self recordParity: event into: records ]
		ifFalse: [
			self recordProblem: event into: records.
			self recordUnknownFrame: event into: records.
			event link = #healed ifTrue: [ records add: (self rangedCode: 12 reason: nil event: event count: nil) ].
			(event link = #broken and: [ event problem isNil ]) ifTrue: [
				records add: (self rangedCode: 11 reason: nil event: event count: nil) ].
			event storedMatches = false ifTrue: [
				records add: (self rangedCode: 14 reason: nil event: event count: nil) ].
			self recordPayload: event into: records ].
	records ifNotEmpty: [ frameFindings at: event offset put: records ]
]

{ #category : #private }
GtsV2WireFindings >> recordFrameWireFields: event [
	| linkCode storedCode |
	linkCode := #(linked healed broken) indexOf: event link.
	storedCode := event storedMatches ifNotNil: [ :matches | matches ifTrue: [ 1 ] ifFalse: [ 2 ] ].
	frames add: { position. event offset. event end - event offset.
		self option: event frameType. linkCode. self typedPayload: event payload. self option: storedCode }.
	event frame isTransparent ifTrue: [
		transparentPositions add: position.
		^ self ].
	event effectiveIdentifier ifNil: [ ^ self ].
	(anchorLost or: [ event detached or: [ event link = #broken ] ])
		ifTrue: [ anchorLost := true ]
		ifFalse: [ anchoredCount := anchoredCount + 1 ]
]

{ #category : #private }
GtsV2WireFindings >> typedPayload: result [
	^ result state caseOf: {
		[ #verified ] -> [ #(1) ].
		[ #damaged ] -> [ #(2) ].
		[ #unchecked ] -> [ { 3. result reason = 'unknown_codec' ifTrue: [ 1 ] ifFalse: [ 2 ] } ] }
]

{ #category : #private }
GtsV2WireFindings >> recordUnknownFrame: event into: records [
	(newerRegistry and: [ event frame hasUnknownType ]) ifFalse: [ ^ self ].
	(self readerRegistry >= 2 and: [ #(17 18) includes: event frameType ]) ifTrue: [ ^ self ].
	event frame hasUnknownCriticalType
		ifTrue: [ records add: (self unsupportedCritical: event frameType) ]
		ifFalse: [ records add: (self unknown: 2 subject: { 2. event frameType }) ]
]

{ #category : #private }
GtsV2WireFindings >> unsupportedCritical: type [
	^ { 6. #(1). { 2. { 2. type } }. { 2. position }. #(1). #(1). #(1) }
]

{ #category : #private }
GtsV2WireFindings >> recordProblem: event into: records [
	| reason |
	event problem ifNil: [ ^ self ].
	reason := self malformedReason: event problem.
	reason ifNotNil: [ records add: (self rangedCode: 7 reason: reason event: event count: nil) ]
]

{ #category : #private }
GtsV2WireFindings >> malformedReason: problem [
	| index |
	index := #('not_deterministic' 'wrong_type' 'wrong_length' 'out_of_range' 'unregistered_value'
		'unordered_or_repeated' 'inconsistent_counts' 'forbidden_combination' 'codec_constraint')
		indexOf: problem.
	^ index > 0 ifTrue: [ index + 2 ]
]

{ #category : #private }
GtsV2WireFindings >> recordPayload: event into: records [
	| result reason index |
	result := event payload.
	reason := result reason.
	reason ifNil: [ ^ self ].
	result isInherited ifTrue: [ ^ self ].
	reason = 'unknown_codec' ifTrue: [
		records add: (self unknown: 1 subject: { 1. event frame payload codecCode }).
		^ self ].
	index := #('payload_digest' 'decoded_length' 'decode_failed' 'reference_target') indexOf: reason.
	index > 0 ifTrue: [
		records add: (self rangedCode: 13 reason: (#(12 13 16 103) at: index) event: event count: nil).
		^ self ].

	index := #('decoded_size' 'stored_size' 'total_decoded' 'nesting_depth') indexOf: reason.
	index > 0 ifTrue: [
		records add: (self rangedCode: 20 reason: (#(30 31 86 100) at: index) event: event count: result count) ]
]

{ #category : #private }
GtsV2WireFindings >> unknown: reason subject: subject [
	^ { 5. { 2. reason }. { 2. subject }. { 2. position }. #(1). #(1). #(1) }
]

{ #category : #private }
GtsV2WireFindings >> recordGapAt: offset to: end reason: reason [
	| torn |
	torn := reason = 'torn_tail'.
	"A gap that a resync item ends counts once, before the first segment too (P1-102, P7-79)."
	(torn or: [ end < inputLength ]) ifTrue: [ leftOut := leftOut + 1 ].
	fileFindings add: (self code: (torn ifTrue: [ 9 ] ifFalse: [ 8 ])
		reason: nil position: nil offset: offset length: end - offset count: nil)
]

{ #category : #private }
GtsV2WireFindings >> recordRefusal: event [
	| owner at findings |
	owner := { currentItem. previousItem } detect: [ :item |
		item notNil and: [ event offset >= item first and: [ event offset < item second ] ] ] ifNone: [ nil ].
	findings := owner
		ifNil: [ segment ifNil: [ fileFindings ] ]
		ifNotNil: [ owner fourth ].
	at := owner
		ifNil: [ segment ifNil: [ 0 ] ifNotNil: [ position + 1 ] ]
		ifNotNil: [ owner third ].
	findings add: (self code: 20 reason: 86 position: at offset: event offset
		length: event end - event offset count: event payload count)
]

{ #category : #private }
GtsV2WireFindings >> remember: event [
	"On a rejected scan of two complete items, the candidate can begin in the first."
	previousItem := currentItem.
	currentItem := { event offset. event end. position. segment }
]

{ #category : #private }
GtsV2WireFindings >> recordParity: event into: records [
	positions at: event offset put: position.
	event isDamagedParity
		ifTrue: [ records add: (self positionalCode: 30 reason: nil position: position count: nil) ]
		ifFalse: [
			self recordPayload: event into: records.
			(event parityFinding = 'unknown_frame_type' and: [ foldStopped not ]) ifTrue: [
				records add: (self unknown: 2 subject: #(2 16)) ] ].
	event parityShardFindings do: [ :finding |
		| mismatch reason |
		mismatch := finding first = 'parity_mismatch'.
		reason := mismatch ifTrue: [ finding second = 'data' ifTrue: [ 40 ] ifFalse: [ 41 ] ].
		records add: (self positionalCode: (mismatch ifTrue: [ 31 ] ifFalse: [ 32 ])
			reason: reason position: position count: finding third) ].
	event parityFinding = 'parity_stale' ifTrue: [
		records add: (self positionalCode: 33 reason: nil position: position count: nil) ]
]

{ #category : #observing }
GtsV2WireFindings >> addRepair: finding [
	| records at |
	at := positions at: finding second.
	records := frameFindings at: finding second ifAbsentPut: [ OrderedCollection new ].
	finding first = 'repaired'
		ifTrue: [ records add: (self positionalCode: 35 reason: nil position: at count: finding third) ]
		ifFalse: [ records add: (self positionalCode: 34
			reason: (finding third = 'too_many_erasures' ifTrue: [ 42 ] ifFalse: [ 43 ])
			position: at count: nil) ]
]

{ #category : #observing }
GtsV2WireFindings >> tailAt: offset length: length [
	segment add: (self code: 36 reason: nil position: nil offset: offset length: length count: nil)
]

{ #category : #private }
GtsV2WireFindings >> positionalCode: code reason: reason position: at count: count [
	^ self code: code reason: reason position: at offset: nil length: nil count: count
]

{ #category : #private }
GtsV2WireFindings >> rangedCode: code reason: reason event: event count: count [
	^ self code: code reason: reason position: position offset: event offset length: event end - event offset count: count
]

{ #category : #private }
GtsV2WireFindings >> code: code reason: reason position: at offset: offset length: length count: count [
	^ { code. self option: reason. #(1). self option: at.
		self option: offset. self option: length. self option: count }
]

{ #category : #private }
GtsV2WireFindings >> option: value [
	^ value ifNil: [ #(1) ] ifNotNil: [ { 2. value } ]
]

{ #category : #private }
GtsV2WireFindings >> ordered: findings [
	^ self ordered: findings parity: false
]

{ #category : #private }
GtsV2WireFindings >> ordered: findings parity: parity [
	| keyed |
	keyed := findings asArray collect: [ :finding |
		| at |
		at := finding fourth.
		{ self stepOf: finding parity: parity. (at size = 1 ifTrue: [ -1 ] ifFalse: [ at second ]).
			GtsCborWriter encode: finding. finding } ].
	keyed sort: [ :left :right |
		left first = right first
			ifTrue: [
				left second = right second
					ifTrue: [ (GtsCose compareBytes: left third with: right third) <= 0 ]
					ifFalse: [ left second < right second ] ]
			ifFalse: [ left first < right first ] ].
	^ keyed collect: [ :entry | entry fourth ]
]

{ #category : #private }
GtsV2WireFindings >> stepOf: finding parity: parity [
	| code |
	claimSteps at: finding ifPresent: [ :step | ^ step ].
	code := finding first.
	code <= 3 ifTrue: [ ^ 1 ].
	(#(8 9) includes: code) ifTrue: [ ^ 2 ].
	(#(4 42 43) includes: code) ifTrue: [ ^ 3 ].
	code = 7 ifTrue: [
		finding second second = 11 ifTrue: [ ^ 7 ].
		^ finding fourth second = 0 ifTrue: [ 3 ] ifFalse: [ 4 ] ].
	code = 5 ifTrue: [
		finding second second = 1 ifTrue: [ ^ 7 ].
		^ parity ifTrue: [ 11 ] ifFalse: [ 4 ] ].
	(#(6 18) includes: code) ifTrue: [ ^ 4 ].
	(#(11 12) includes: code) ifTrue: [ ^ 5 ].
	code = 14 ifTrue: [ ^ 6 ].
	code = 13 ifTrue: [ ^ 7 ].
	code = 21 ifTrue: [ ^ 11 ].
	(code between: 22 and: 25) ifTrue: [ ^ 16 ].
	(code between: 15 and: 17) ifTrue: [ ^ 13 ].
	(#(40 41) includes: code) ifTrue: [ ^ 20 ].
	(#(46 48) includes: code) ifTrue: [ ^ 21 ].
	code = 20 ifTrue: [ ^ finding second second = 87 ifTrue: [ 2 ] ifFalse: [ 7 ] ].
	(#(44 45) includes: code) ifTrue: [ ^ 14 ].
	(#(19 28 29) includes: code) ifTrue: [ ^ 17 ].
	code = 26 ifTrue: [ ^ 18 ].
	code = 27 ifTrue: [ ^ 22 ].
	code <= 33 ifTrue: [ ^ 8 ].
	code <= 35 ifTrue: [ ^ 9 ].
	^ 10
]

{ #category : #accessing }
GtsV2WireFindings >> labellingContentAt: ordinal [
	"What the labelling replays of the segment at an ordinal: a Dictionary with #graph (the graph frame entries in item order, each as the fold of the read resolves them: { #reserve. position. runs }, { #terms. position. offset. payload. inDoubt. canonical }, { #rows. frame type. columns. position. offset. hiddenBefore. inDoubt } or { #records. record frame }), #blobs (the blob frames as { position. members. pack. offset. length }), #values (the value declarations as { digest. length. position. rebuild }) and #rebuilds (the blob fold result of the segment)."
	^ self labellingSubject retainedContentAt: ordinal
]

{ #category : #accessing }
GtsV2WireFindings >> labellingRecordFrames [
	"The record frames of the read as { segment ordinal. position. entries. term limit. hidden before. in doubt. offset }."
	^ self labellingSubject retainedRecordFrames
]

{ #category : #accessing }
GtsV2WireFindings >> labellingIdentifierLists [
	"The identifiers of the frames of each segment as { identifier. whether a commit. whether the link is broken }."
	^ self labellingSubject retainedIdentifierLists
]

{ #category : #accessing }
GtsV2WireFindings >> labellingValidCommits [
	^ self labellingSubject retainedValidCommits
]

{ #category : #accessing }
GtsV2WireFindings >> labellingSubject [
	"The findings whose retained frames the labelling replays: the replay in which each opened sealed frame stands as its inner frame when the read opened one (P8 6.7), else this read."
	^ (sealedReader ifNotNil: [ :reader | reader shadow ]) ifNil: [ self ]
]

{ #category : #accessing }
GtsV2WireFindings >> retainedContentAt: ordinal [
	^ contents at: ordinal + 1
]

{ #category : #accessing }
GtsV2WireFindings >> retainedRecordFrames [
	^ recordFrames
]

{ #category : #accessing }
GtsV2WireFindings >> retainedIdentifierLists [
	^ identifierLists
]

{ #category : #accessing }
GtsV2WireFindings >> retainedValidCommits [
	^ validCommits
]

{ #category : #accessing }
GtsV2WireFindings >> labellingEventsAt: ordinal [
	"The wire events of a segment that claims the canonical form, in item order starting with its header, or nil."
	^ (contents at: ordinal + 1) at: #events ifAbsent: [ nil ]
]
