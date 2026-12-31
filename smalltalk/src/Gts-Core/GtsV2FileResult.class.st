"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2FileResult,
	#superclass : #Object,
	#instVars : [ 'report', 'labelling', 'visibility', 'canonicalFeed', 'bundleReader' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2FileResult class >> from: aWireFindings labelling: aLabellingSource [
	^ self new setReport: aWireFindings labelling: aLabellingSource
]

{ #category : #'instance creation' }
GtsV2FileResult class >> from: aWireFindings labelling: aLabellingSource canonicalFeed: aFeed [
	^ (self from: aWireFindings labelling: aLabellingSource) setCanonicalFeed: aFeed
]

{ #category : #initialization }
GtsV2FileResult >> setCanonicalFeed: aFeed [
	canonicalFeed := aFeed
]

{ #category : #initialization }
GtsV2FileResult >> bundleReader: aContentRead [
	"The outer read whose nested reads PF-bundle checks 4 and 5 judge, or nil for a nested read, whose result runs no check of PF-bundle (PF-bundle section 4)."
	bundleReader := aContentRead
]

{ #category : #initialization }
GtsV2FileResult >> setReport: aWireFindings labelling: aLabellingSource [
	report := aWireFindings.
	labelling := aLabellingSource.
	^ self
]

{ #category : #assembling }
GtsV2FileResult >> record [
	"The second-generation file_result of P7 1.1 as nested arrays, ready for GtsCborWriter."
	| ordinals outcomes segments fileOutcome |
	ordinals := 0 to: report segmentCount - 1.
	outcomes := ordinals collect: [ :ordinal |
		((report openerFieldsAt: ordinal) second size = 2) ifTrue: [ self labelledOutcomeOf: ordinal ] ].
	fileOutcome := self fileLabelling.
	segments := ordinals collect: [ :ordinal |
		report verifySignaturesOfSegment: ordinal.
		self segmentAt: ordinal outcome: (outcomes at: ordinal + 1) ].
	visibility := self visibilityOf: segments.
	self addUnauthenticatedSuppressFindingTo: segments visibility: visibility.
	fileOutcome ifNotNil: [ self addWholeFileProfileFindingsTo: segments ].
	^ { 2. segments. self fileFindingsWith: fileOutcome.
		fileOutcome ifNil: [ #(1) ] ifNotNil: [ fileOutcome digestOption ].
		visibility. report fileEnd. report wireLeftOut }
]

{ #category : #private }
GtsV2FileResult >> fileLabelling [
	"A file with no segment has no fold to label (P7 1.2, content_digest)."
	(report segmentCount = 0 or: [ report fileEnd = 7 ]) ifTrue: [ ^ nil ].
	^ labelling outcomeOfFile
]

{ #category : #private }
GtsV2FileResult >> fileFindingsWith: outcome [
	| findings |
	findings := report fileFindings.
	outcome ifNil: [ ^ findings ].
	^ report orderedFindings: findings , outcome findings
]

{ #category : #private }
GtsV2FileResult >> visibilityOf: segments [
	"P3, the visible dataset and visibility: the suppress frames that the fold does not fold or that no authenticating signature covers, and the sealed frames that stay unopened."
	| unfolded unopened unauthenticated |
	unfolded := unopened := unauthenticated := 0.
	segments do: [ :segment |
		| ordinal authenticated |
		ordinal := segment first.
		unfolded := unfolded + (report delimitedSuppressAt: ordinal).
		authenticated := report segmentFact: #authenticatedOffsets at: ordinal.
		(segment at: 17) do: [ :frame |
			| type opaque |
			type := frame fourth size = 2 ifTrue: [ frame fourth second ].
			opaque := frame ninth first = 3.
			type = 7 ifTrue: [
				opaque
					ifTrue: [ unfolded := unfolded + 1 ]
					ifFalse: [ (authenticated includes: frame second) ifFalse: [ unauthenticated := unauthenticated + 1 ] ] ].
			(type = 18 and: [ opaque and: [ segment sixth second >= 2 ] ]) ifTrue: [ unopened := unopened + 1 ] ] ].
	report openedSuppressFrames do: [ :found |
		((report segmentFact: #authenticatedOffsets at: found first) includes: found second offset)
			ifFalse: [ unauthenticated := unauthenticated + 1 ] ].
	unopened := report unopenedSealedCount ifNil: [ unopened ].
	^ (unfolded = 0 and: [ unopened = 0 ])
		ifTrue: [ { 1. unauthenticated } ]
		ifFalse: [ { 2. unfolded. unopened. unauthenticated } ]
]

{ #category : #private }
GtsV2FileResult >> labelledOutcomeOf: ordinal [
	"The item limit stops the read before any fold is labelled: the segment has no digest and no labelling finding (P7 1.2)."
	^ report fileEnd = 7
		ifTrue: [ canonicalFeed ifNotNil: [ GtsV2LabellingOutcome digest: nil findings: #() ] ]
		ifFalse: [ labelling outcomeOfSegment: ordinal ]
]

{ #category : #private }
GtsV2FileResult >> segmentAt: ordinal outcome: labelled [
	| opener range readable authentication frames findings outcome canonical profileFindings |
	opener := report openerFieldsAt: ordinal.
	range := report segmentRangeAt: ordinal.
	readable := opener second size = 2.
	authentication := report authenticationAt: ordinal.
	report work boundary.
	outcome := labelled.
	(outcome notNil and: [ canonicalFeed notNil ]) ifTrue: [ outcome := canonicalFeed decorate: outcome ordinal: ordinal ].
	canonical := self canonicalAt: ordinal outcome: outcome.
	profileFindings := self profileFindingsAt: ordinal readable: readable canonical: canonical.
	frames := readable
		ifTrue: [ self framesAt: ordinal outcome: outcome profile: profileFindings second ]
		ifFalse: [ #() ].
	findings := report segmentFindingsAt: ordinal.
	outcome ifNotNil: [ findings := report orderedFindings: findings , outcome findings ].
	profileFindings first isEmpty ifFalse: [ findings := report orderedFindings: findings , profileFindings first ].
	^ { ordinal. range first. range second. opener first. opener second. opener third. opener fourth. opener fifth.
		(self integrityAt: ordinal opener: opener frames: frames findings: findings).
		authentication first.
		readable ifTrue: [ report anchoredFramesAt: ordinal ] ifFalse: [ 0 ].
		readable ifTrue: [ report committedFramesAt: ordinal ] ifFalse: [ 0 ].
		readable ifTrue: [ authentication second ] ifFalse: [ 0 ].
		readable ifTrue: [ report transparentFramesAt: ordinal ] ifFalse: [ #() ].
		canonical.
		outcome ifNil: [ #(1) ] ifNotNil: [ outcome digestOption ].
		frames.
		findings }
]

{ #category : #private }
GtsV2FileResult >> framesAt: ordinal outcome: outcome profile: profileFindings [
	| closing |
	closing := self closingIndexOf: ordinal outcome: outcome.
	^ (report frameWireFieldsAt: ordinal) collect: [ :fields |
		| offset findings |
		offset := fields second.
		findings := report frameFindingsAt: offset.
		(closing notNil and: [ closing first = offset ]) ifTrue: [
			findings := report orderedFindings: findings , closing second ].
		outcome ifNotNil: [
			| added |
			added := outcome frameFindingsAt: fields first.
			added isEmpty ifFalse: [ findings := report orderedFindings: findings , added ] ].
		profileFindings at: fields first ifPresent: [ :added | findings := report orderedFindings: findings , added ].
		(report sealedFrameAt: ordinal position: fields first)
			ifNil: [
				fields , {
					report signaturesAt: offset.
					(report wireFoldStateAt: offset) ifNil: [ #(1) ].
					(report rebuildsAt: offset).
					findings } ]
			ifNotNil: [ :sealed | self sealedFrame: sealed fields: fields signatures: (report signaturesAt: offset) findings: findings ] ]
]

{ #category : #private }
GtsV2FileResult >> closingIndexOf: ordinal outcome: outcome [
	"{ offset. findings } of the index that closes the segment when its claim disagrees with the labelling of the own fold of the segment (P5): the statistics under the reason index_directory unless the directory already failed, the content digest under index_digest."
	| frames transparent last claim statistics reasons position failedDirectory |
	(outcome isNil or: [ outcome statistics isNil ]) ifTrue: [ ^ nil ].
	transparent := (report transparentFramesAt: ordinal) asSet.
	frames := (report frameWireFieldsAt: ordinal) reject: [ :fields | transparent includes: fields first ].
	frames isEmpty ifTrue: [ ^ nil ].
	last := frames last.
	(last fourth size = 2 and: [ last fourth second = 15 ]) ifFalse: [ ^ nil ].
	frames allButLast do: [ :fields |
		((report wireFoldStateAt: fields second) ifNil: [ #(1) ]) first = 3 ifTrue: [ ^ nil ] ].
	claim := report indexClaimAt: last second.
	(claim isArray and: [ claim size = 6 and: [ (claim at: 3) isArray ] ]) ifFalse: [ ^ nil ].
	position := last first.
	reasons := OrderedCollection new.
	failedDirectory := (report frameFindingsAt: last second) anySatisfy: [ :finding |
		finding first = 18 and: [ finding second = #(2 22) ] ].
	statistics := outcome statistics.
	(failedDirectory not and: [ (self statistics: statistics matches: (claim at: 3)) not ]) ifTrue: [ reasons add: 22 ].
	(claim at: 5) = outcome digestOption ifFalse: [ reasons add: 20 ].
	^ { last second. (reasons collect: [ :reason | report indexClaimFinding: reason at: position ]) asArray }
]

{ #category : #private }
GtsV2FileResult >> statistics: statistics matches: claimed [
	| predicates |
	predicates := (statistics at: #predicates) asSortedCollection: [ :a :b | a first <= b first ].
	^ claimed size = 4 and: [
		claimed first = (statistics at: #lines) and: [
		(claimed at: 2) = (statistics at: #records) and: [
		(claimed at: 3) = (statistics at: #blanks) and: [
		(claimed at: 4) asArray = (predicates collect: [ :pair | { pair first. pair second } ]) asArray ] ] ] ]
]

{ #category : #private }
GtsV2FileResult >> sealedFrame: sealed fields: fields signatures: signatures findings: wireFindings [
	"A keys or sealed frame as the sealing layer judged it (P8 7.2): its findings, fold state, payload state and rebuilds replace those of the wire read. The findings that the wire read makes whatever the fold stay: the uncommitted tail, the link (chain_break unless the frame is malformed, P1 5.1), the stored check (P8-19), and the outcome of the payload check of a frame that is not opened. A frame with a broken link has the payload state of that check. A keys frame that is not judged keeps the result of the wire read."
	| typedPayload state resultFields kept |
	(sealed opaqueReason isNil and: [ sealed isResolved not and: [ sealed isApplied not ] ]) ifTrue: [
		^ fields , { signatures. (report wireFoldStateAt: fields second) ifNil: [ #(1) ]. #(). wireFindings } ].
	typedPayload := sealed payloadState
		ifNil: [ (sealed frameType = 17 or: [ sealed hasEnvelopeFault or: [ sealed opaqueReason = 6 ] ]) ifTrue: [ fields sixth ] ifFalse: [ #(1) ] ]
		ifNotNil: [ :payloadState |
			payloadState isArray
				ifTrue: [ { 3. payloadState second isInteger ifTrue: [ payloadState second ] ifFalse: [ 2 ] } ]
				ifFalse: [ payloadState == #damaged ifTrue: [ #(2) ] ifFalse: [ #(1) ] ] ].
	state := (sealed isFolded or: [ sealed isApplied ]) ifTrue: [ #(1) ] ifFalse: [ { 3. sealed opaqueReason } ].
	kept := wireFindings select: [ :finding |
		(#(12 14 17 46) includes: finding first) or: [
			(finding first = 11 and: [ sealed opaqueReason ~= 2 ]) or: [
				(#(13 20) includes: finding first) and: [ typedPayload first ~= 1 ] ] ] ].
	resultFields := fields copy.
	resultFields at: 6 put: typedPayload.
	^ resultFields , { signatures. state. sealed rebuilds asArray.
		(report orderedSealed: sealed with: kept) }
]

{ #category : #private }
GtsV2FileResult >> profileFindingsAt: ordinal readable: readable canonical: canonical [
	"The profile_violation findings of the checks of the profile that a readable segment declares, as { findings of the segment. findings by frame position } (P7 R21). The checks of one profile are those of PF-dist, PF-evidence and PF-stream."
	| profile checks run violations segmentFindings framed |
	segmentFindings := OrderedCollection new.
	framed := Dictionary new.
	profile := readable ifTrue: [ report profileOf: ordinal ].
	profile ifNil: [ ^ { segmentFindings. framed } ].
	checks := report checksRunOf: profile.
	"PF-container check 14 judges the header of the segment: a header that claims canonical form (PF-container section 6)."
	(profile = 6 and: [ checks >= 14 and: [ report segmentFact: #claimsCanonical at: ordinal ] ]) ifTrue: [
		segmentFindings add: (GtsV2ProfileChecks finding: { 14. nil. nil } profile: 6) ].
	(GtsV2ProfileChecks judgesWholeFile: profile) ifTrue: [ ^ { segmentFindings. framed } ].
	run := GtsV2ProfileChecks over: (report profileItemsAt: ordinal).
	violations := profile caseOf: {
		[ 1 ] -> [ run distViolationsOf: canonical segments: report segmentCount checks: checks ].
		[ 2 ] -> [ run
			evidenceViolationsLineageUnchecked: (ordinal > 0 and: [ (report lineageCheckedAt: ordinal) not ])
			tail: (report uncommittedTailAt: ordinal)
			signatures: [ :item | report signaturesAt: item offset ]
			checks: checks ].
		[ 3 ] -> [ run streamViolationsChecks: checks ] }.
	violations do: [ :violation |
		| finding |
		finding := GtsV2ProfileChecks finding: violation profile: profile.
		violation second
			ifNil: [ segmentFindings add: finding ]
			ifNotNil: [ :at | (framed at: at ifAbsentPut: [ OrderedCollection new ]) add: finding ] ].
	^ { segmentFindings. framed }
]

{ #category : #private }
GtsV2FileResult >> addUnauthenticatedSuppressFindingTo: segments visibility: visibility [
	"PF-evidence check 7, over the whole file once: the number of folded suppress frames that are not authenticated, in the last segment whose readable header declares the profile (P7 R21)."
	| reporting |
	((report checksRunOf: 2) >= 7 and: [ visibility last > 0 ]) ifFalse: [ ^ self ].
	reporting := segments reverse detect: [ :segment | (report profileOf: segment first) = 2 ] ifNone: [ ^ self ].
	reporting at: 18 put: (report orderedFindings: (reporting at: 18) , {
		GtsV2ProfileChecks finding: { 7. nil. visibility last } profile: 2 }).
]

{ #category : #private }
GtsV2FileResult >> addWholeFileProfileFindingsTo: segments [
	"The checks of PF-bundle, PF-rollset and PF-files judge the fold of the file, so they run once, after the closing phase of every segment, and stand in the findings of the last segment whose readable header declares the profile (P7 R21)."
	#(7 5 6 4) do: [ :profile |
		| checks reporting |
		checks := report checksRunOf: profile.
		(checks > 0 and: [ profile ~= 4 or: [ bundleReader notNil ] ]) ifTrue: [
			reporting := segments reverse detect: [ :segment | (report profileOf: segment first) = profile ] ifNone: [ nil ].
			reporting ifNotNil: [
				| violations |
				violations := profile = 4
					ifTrue: [ ((GtsV2BundleChecks over: labelling foldOfFile reader: bundleReader) violationsChecks: checks)
						collect: [ :each | { each first. nil. each second } ] ]
					ifFalse: [
						profile = 6
							ifTrue: [ self containerViolationsChecks: checks ]
							ifFalse: [ GtsV2ProfileChecks wholeFileViolationsOf: profile over: labelling foldOfFile checks: checks ] ].
				violations isEmpty ifFalse: [
					reporting at: 18 put: (report orderedFindings: (reporting at: 18) , (violations collect: [ :violation |
						GtsV2ProfileChecks finding: violation profile: profile ])) ] ] ] ]
]

{ #category : #private }
GtsV2FileResult >> containerViolationsChecks: checks [
	"PF-container checks 1 to 13 and 15 to 17 over the fold of the file and the graph states that its exports name, as { check. nil. count }; check 1 counts the suppress frame items of the segments with a readable header and the inner frames opened from sealed frames."
	| folded |
	folded := labelling foldOfFile.
	^ ((GtsV2ContainerChecks
		over: (GtsV2ProfileDataset over: folded)
		folded: folded
		content: (GtsV2LabellingContent on: report)
		suppressFrames: report suppressItemCount + report openedSuppressFrames size) violationsChecks: checks)
		collect: [ :each | { each first. nil. each second } ]
]

{ #category : #private }
GtsV2FileResult >> canonicalAt: ordinal outcome: outcome [
	"A segment that makes no canonical claim has every state not_claimed. The judgement of a claim belongs to the canonical check."
	(report segmentFact: #claimsCanonical at: ordinal) ifFalse: [ ^ { false. #(2 5). #(2 5). #(2 5). #(1) } ].
	(outcome notNil and: [ outcome canonical notNil ]) ifTrue: [
		| judged |
		judged := outcome canonical.
		(outcome digest notNil and: [ judged third first ~= 2 ]) ifTrue: [ labelling debitCanonicalOfSegment: ordinal ].
		^ judged ].
	^ GtsV2EnvelopeError signal: 'the canonical claim of segment ', ordinal printString, ' is not checked by this reader'
]

{ #category : #private }
GtsV2FileResult >> integrityAt: ordinal opener: opener frames: frames findings: segmentFindings [
	"P7 1.3, INTEGRITY: 1 intact, 2 intact_unchecked, 3 damaged, 4 not_checked."
	| transparent damagedCodes damaged unchecked |
	opener second size = 2 ifFalse: [
		^ opener third size = 1 ifTrue: [ 3 ] ifFalse: [ 4 ] ].
	transparent := (report transparentFramesAt: ordinal) asSet.
	damagedCodes := #(7 13 52).
	damaged := (report segmentFact: #damagedRegion at: ordinal)
		or: [ (segmentFindings anySatisfy: [ :finding | damagedCodes includes: finding first ])
		or: [ frames anySatisfy: [ :frame |
			(transparent includes: frame first) not and: [
				frame fifth = 3 or: [ frame sixth first = 2
					or: [ frame last anySatisfy: [ :finding | damagedCodes includes: finding first ] ] ] ] ] ] ].
	damaged ifTrue: [ ^ 3 ].
	unchecked := frames anySatisfy: [ :frame |
		(transparent includes: frame first) not and: [
			frame sixth first = 3 or: [ frame last anySatisfy: [ :finding |
				finding first = 20 and: [ #(30 89 90) includes: finding second second ] ] ] ] ].
	^ unchecked ifTrue: [ 2 ] ifFalse: [ 1 ]
]
