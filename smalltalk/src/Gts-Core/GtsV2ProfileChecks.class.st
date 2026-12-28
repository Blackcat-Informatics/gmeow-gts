"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ProfileChecks,
	#superclass : #Object,
	#instVars : [ 'items' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2ProfileChecks class >> over: profileItems [
	"The checks of PF-dist, PF-evidence and PF-stream over the items of one readable segment, as GtsV2ProfileItem in item order, the opener first."
	^ self new setItems: profileItems
]

{ #category : #constants }
GtsV2ProfileChecks class >> checksOf: profile [
	"The number of checks this reader implements for a profile, or 0 for a profile it does not implement."
	^ profile caseOf: {
		[ 1 ] -> [ 5 ].
		[ 2 ] -> [ 8 ].
		[ 3 ] -> [ 2 ].
		[ 4 ] -> [ 5 ].
		[ 5 ] -> [ 11 ].
		[ 6 ] -> [ 17 ].
		[ 7 ] -> [ 6 ] } otherwise: [ 0 ]
]

{ #category : #constants }
GtsV2ProfileChecks class >> judgesWholeFile: profile [
	"Whether the checks of a profile judge the fold of the whole file, once for the file (PF-bundle 4, PF-files 5, PF-container 6, PF-rollset 3); the one check of PF-container that judges a segment header, check 14, is not among them."
	^ #(4 5 6 7) includes: profile
]

{ #category : #'whole file' }
GtsV2ProfileChecks class >> wholeFileViolationsOf: profile over: folded checks: checks [
	"The checks of PF-files (5) or PF-rollset (7) over the fold of the file, as { check. nil. count of subjects }. PF-bundle (4) judges the tree of nested reads and runs in GtsV2BundleChecks; PF-container (6) judges the graph states of the file and runs in GtsV2ContainerChecks."
	| data found |
	data := GtsV2ProfileDataset over: folded.
	found := profile = 7
		ifTrue: [ (GtsV2RollsetChecks over: data) violationsChecks: checks ]
		ifFalse: [ (GtsV2FilesChecks over: data) violationsChecks: checks ].
	^ found collect: [ :each | { each first. nil. each second } ]
]

{ #category : #constants }
GtsV2ProfileChecks class >> finding: violation profile: profile [
	"The profile_violation finding of a violation { check. position or nil. count or nil }: the reason absent, the subject [4, profile, present(check)] and no offset or length (P2, the fields of a finding that are present)."
	^ { 46. #(1). { 2. { 4. profile. { 2. violation first } } }. self option: violation second. #(1). #(1). self option: violation third }
]

{ #category : #private }
GtsV2ProfileChecks class >> option: value [
	^ value ifNil: [ #(1) ] ifNotNil: [ { 2. value } ]
]

{ #category : #constants }
GtsV2ProfileChecks class >> ceiling [
	"The decoded ceiling Cd and the stored ceiling Cs of PF-dist: the minimum capacity of P7."
	^ 1 bitShift: 26
]

{ #category : #constants }
GtsV2ProfileChecks class >> evidenceCadence [
	^ 1024
]

{ #category : #constants }
GtsV2ProfileChecks class >> streamCadence [
	^ 200
]

{ #category : #constants }
GtsV2ProfileChecks class >> spanLength [
	^ 4194304
]

{ #category : #initialization }
GtsV2ProfileChecks >> setItems: profileItems [
	items := profileItems
]

{ #category : #'profile dist' }
GtsV2ProfileChecks >> distViolationsOf: canonical segments: segmentCount checks: checks [
	"PF-dist section 5, checks 1 to 5, as { check. position. count }. The canonical result is the record [claimed, structure, labelling, storage, first difference] of the segment."
	| found ceiling |
	found := OrderedCollection new.
	ceiling := self class ceiling.
	(checks >= 1 and: [ canonical first not or: [ canonical second first = 3 or: [ canonical third first = 3 ] ] ])
		ifTrue: [ found add: { 1. nil. nil } ].
	(checks >= 2 and: [ segmentCount > 1 ]) ifTrue: [ found add: { 2. nil. segmentCount } ].
	items do: [ :item |
		"An item whose envelope was refused has no decoded fields and gives none of these checks."
		(item isFrame and: [ item hasEnvelope ]) ifTrue: [
			(checks >= 3 and: [ item decodedLength > ceiling ])
				ifTrue: [ found add: { 3. item position. item decodedLength } ].
			checks >= 4 ifTrue: [
				(item storedSizes detect: [ :size | size > ceiling ] ifNone: [ nil ]) ifNotNil: [ :size |
					found add: { 4. item position. size } ] ].
			(checks >= 5 and: [ item frameType = 17 or: [ item frameType = 18 ] ])
				ifTrue: [ found add: { 5. item position. nil } ] ] ].
	^ found
]

{ #category : #'profile evidence' }
GtsV2ProfileChecks >> evidenceViolationsLineageUnchecked: lineageUnchecked tail: tail signatures: signatures checks: checks [
	"PF-evidence section 5, checks 1 to 6 and 8, as { check. position. count }. The tail is { position. count } of the uncommitted tail or nil, and signatures answers the signature_result records of an item as arrays with the algorithm third and authenticated seventh."
	| found pinned |
	found := OrderedCollection new.
	pinned := 2.
	(checks >= 1 and: [ lineageUnchecked ]) ifTrue: [ found add: { 1. nil. nil } ].
	checks >= 2 ifTrue: [
		(self intervalsOver: self class evidenceCadence) do: [ :interval | found add: { 2. interval first. interval second } ] ].
	(checks >= 3 and: [ tail notNil ]) ifTrue: [ found add: { 3. tail first. tail second } ].
	checks >= 4 ifTrue: [
		items do: [ :item |
			| results |
			item isCounted ifTrue: [
				results := signatures value: item.
				(item frameType = 14 and: [ item signaturesMalformed not ]) ifTrue: [
					| own |
					own := results select: [ :result | (result at: 3) = pinned ].
					own isEmpty
						ifTrue: [ found add: { 4. item position. nil } ]
						ifFalse: [
							(checks >= 5 and: [ (own anySatisfy: [ :result | result at: 7 ]) not ])
								ifTrue: [ found add: { 5. item position. nil } ] ] ].
				checks >= 6 ifTrue: [
					| other |
					other := (results reject: [ :result | (result at: 3) = pinned ]) size.
					other > 0 ifTrue: [ found add: { 6. item position. other } ] ] ] ] ].
	(checks >= 8 and: [ (items anySatisfy: [ :item | item isValidCommit ]) not ])
		ifTrue: [ found add: { 8. nil. nil } ].
	^ found
]

{ #category : #'profile stream' }
GtsV2ProfileChecks >> streamViolationsChecks: checks [
	"PF-stream section 5, checks 1 and 2, as { check. position. count }."
	| found |
	found := OrderedCollection new.
	(self intervalsOver: self class streamCadence) do: [ :interval | found add: { 1. interval first. interval second } ].
	checks >= 2 ifTrue: [ self addMissingParityTo: found ].
	^ found
]

{ #category : #private }
GtsV2ProfileChecks >> intervalsOver: cadence [
	"The commit intervals that hold more than the cadence of ordinary frames, as { the frame that is cadence + 1 th in the interval. its number of frames }. Transparent frames and frames without an effective identifier neither belong to an interval nor end one."
	| found count firstOver |
	found := OrderedCollection new.
	count := 0.
	items do: [ :item |
		item isCounted ifTrue: [
			item isValidCommit
				ifTrue: [
					count > cadence ifTrue: [ found add: { firstOver. count } ].
					count := 0 ]
				ifFalse: [
					count := count + 1.
					count = (cadence + 1) ifTrue: [ firstOver := item position ] ] ] ].
	count > cadence ifTrue: [ found add: { firstOver. count } ].
	^ found
]

{ #category : #private }
GtsV2ProfileChecks >> addMissingParityTo: found [
	"A full span is due only when another ordinary frame follows the item that reaches it (PF-stream-8); its parity frame stands at the position of that item, plus one, plus the number of spans the item reaches before it (PF-stream-9)."
	| lastOrdinary damaged frames span streamSize |
	span := self class spanLength.
	lastOrdinary := 0.
	items do: [ :item | item isOrdinary ifTrue: [ lastOrdinary := item position ] ].
	damaged := ((items select: [ :item | item isDamagedParity ]) collect: [ :item | item position ]) asSet.
	frames := (items select: [ :item | item isFrame ]) asArray.
	streamSize := 0.
	items do: [ :item |
		(item position < lastOrdinary and: [ item isFrame not or: [ item isTransparent not ] ]) ifTrue: [
			| firstSpan reached |
			firstSpan := streamSize // span.
			streamSize := streamSize + item size.
			reached := streamSize // span - firstSpan.
			reached > 0 ifTrue: [
				| missing |
				missing := reached - (self parityCountAfter: item reaching: reached from: firstSpan among: frames excluding: damaged).
				missing > 0 ifTrue: [ found add: { 2. item position. missing } ] ] ] ]
]

{ #category : #private }
GtsV2ProfileChecks >> parityCountAfter: item reaching: reached from: firstSpan among: frames excluding: damaged [
	"The number of spans that the item reaches whose parity frame stands in its place among the frames after the item and is not damaged."
	| span count |
	span := self class spanLength.
	count := 0.
	frames do: [ :candidate |
		| distance expected |
		distance := candidate position - item position.
		(distance > 0 and: [ distance <= reached ]) ifTrue: [
			expected := (firstSpan + distance - 1) * span.
			(candidate frameType = 16 and: [ candidate hasEnvelope and: [
				(damaged includes: candidate position) not and: [
				candidate parityFirst = expected and: [ candidate parityEnd = (expected + span) ] ] ] ])
				ifTrue: [ count := count + 1 ] ] ].
	^ count
]
