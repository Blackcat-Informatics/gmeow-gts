"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CommitChecks,
	#superclass : #Object,
	#instVars : [ 'range', 'head', 'typeRuns', 'runType', 'runLength', 'packs', 'graphs', 'position', 'committedFrames', 'tailFrames', 'tailPosition', 'tailOffset', 'hasIndex', 'uncomparedDirectories', 'reader', 'foldStopped' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2CommitChecks class >> openedBy: identifier [
	"The checks of a segment for a reader of registry version 1."
	^ self openedBy: identifier reader: 1
]

{ #category : #'instance creation' }
GtsV2CommitChecks class >> openedBy: identifier reader: version [
	"The checks of a segment for a reader that implements the registry version."
	^ self new initializeOpener: identifier reader: version
]

{ #category : #testing }
GtsV2CommitChecks class >> needsDecoded: event [
	^ event isIndex or: [ (event frame notNil and: [ event frame isRegistry3Metadata ]) or: [ #(1 2 3 4 5 6 7 8 9 10 11 12 13) includes: event frameType ] ]
]

{ #category : #testing }
GtsV2CommitChecks class >> supportsOpener: event [
	^ event effectiveIdentifier notNil and: [ #(1 3) includes: event opener registry ]
]

{ #category : #initialization }
GtsV2CommitChecks >> initializeOpener: identifier reader: version [
	range := GtsV2Range new.
	range add: identifier.
	head := identifier.
	typeRuns := ByteArray new writeStream.
	runLength := 0.
	packs := GtsV2PackClaims new.
	graphs := GtsV2GraphClaims new.
	uncomparedDirectories := OrderedCollection new.
	position := 0.
	committedFrames := 0.
	tailFrames := 0.
	hasIndex := false.
	reader := version.
	foldStopped := false.
	^ self
]

{ #category : #configuring }
GtsV2CommitChecks >> foldStopped: aBoolean [
	"Whether the fold of the segment has stopped before the frame that is observed next (P5 4.3): the graph and pack directories are then not compared, and an unknown value of an index is read as a value."
	foldStopped := aBoolean
]

{ #category : #validating }
GtsV2CommitChecks >> observeDamagedRegion [
	position := position + 1.
	graphs observeDamagedRegion
]

{ #category : #validating }
GtsV2CommitChecks >> observeUnreadableTerms [
	graphs abandonTermIdentity
]

{ #category : #accessing }
GtsV2CommitChecks >> committedFrames [
	^ committedFrames
]

{ #category : #accessing }
GtsV2CommitChecks >> tailFrames [
	^ tailFrames
]

{ #category : #accessing }
GtsV2CommitChecks >> tailPosition [
	^ tailPosition
]

{ #category : #accessing }
GtsV2CommitChecks >> tailOffset [
	^ tailOffset
]

{ #category : #accessing }
GtsV2CommitChecks >> hasIndex [
	^ hasIndex
]

{ #category : #accessing }
GtsV2CommitChecks >> uncomparedDirectories [
	^ uncomparedDirectories
]

{ #category : #validating }
GtsV2CommitChecks >> observe: event findingsDo: aBlock [
	^ self observe: event classifiedFindingsDo: [ :code :reason :at :count |
		| message |
		message := code asString.
		reason ifNotNil: [ message := message, ' (', reason, ')' ].
		aBlock value: message value: at value: count ]
]

{ #category : #validating }
GtsV2CommitChecks >> observe: event classifiedFindingsDo: aBlock [
	^ self observe: event rowsDo: [ :columns | ] classifiedFindingsDo: aBlock
]

{ #category : #validating }
GtsV2CommitChecks >> observe: event rowsDo: rows classifiedFindingsDo: aBlock [
	| identifier validCommit |
	validCommit := false.
	position := position + 1.
	identifier := event effectiveIdentifier.
	"A row or pack frame after the fold of its segment has stopped is not judged (P7 R11)."
	(event frameType isNotNil and: [ event frameType between: 1 and: 5 ]) ifTrue: [
		(foldStopped and: [ event frameType > 1 ])
			ifTrue: [ graphs observeStoppedFold ]
			ifFalse: [
				graphs observe: event position: range leafCount - 1 reader: reader rowsDo: rows report: [ :code :reason |
					aBlock value: code value: reason value: position value: nil ] ] ].
	(identifier isNotNil and: [ event frameType = 13 ]) ifTrue: [
		foldStopped
			ifTrue: [ packs observeStoppedFold ]
			ifFalse: [
				packs observe: event position: range leafCount - 1 report: [ :code :reason |
					aBlock value: code value: reason value: position value: nil ] ] ].
	event isIndex
		ifTrue: [
			hasIndex := true.
			(event problem isNil and: [ (#(linked healed) includes: event link) and: [
				event payload state = #verified and: [ event payload decoded isNotNil ] ] ]) ifTrue: [
				self checkIndex: event findingsDo: aBlock ] ]
		ifFalse: [
			identifier ifNotNil: [
				tailFrames = 0 ifTrue: [
					tailPosition := position.
					tailOffset := event offset ].
				tailFrames := tailFrames + 1 ] ].
	(event frameType = 14 and: [ event problem isNil and: [ event frame content size <= (1 bitShift: 26) and: [ event payload state ~= #unchecked or: [ event payload reason ~= 'stored_size' ] ] ] ]) ifTrue: [
		validCommit := self check: event frame content link: event link findingsDo: aBlock ].
	identifier ifNotNil: [
		range add: identifier.
		head := identifier.
		self recordType: event frameType ].
	^ validCommit
]

{ #category : #private }
GtsV2CommitChecks >> recordType: type [
	typeRuns ifNil: [ ^ self ].
	"A frame item has a type only by a value (P1, the locator); a frame of no type belongs to no run."
	type isNil ifTrue: [
		typeRuns := nil.
		^ self ].
	type = runType ifTrue: [ runLength := runLength + 1. ^ self ].
	runLength > 0 ifTrue: [
		GtsCborWriter write: { runType. runLength } on: typeRuns.
		"A larger run list cannot fit in a verified index payload."
		typeRuns position >= (1 bitShift: 26) ifTrue: [ typeRuns := nil ] ].
	runType := type.
	runLength := 1
]

{ #category : #private }
GtsV2CommitChecks >> expectedTypeRuns [
	^ typeRuns ifNotNil: [
		{ typeRuns originalContents. typeRuns position.
			(runLength = 0 ifTrue: [ #[] ] ifFalse: [ GtsCborWriter encode: { runType. runLength } ]) } ]
]

{ #category : #validating }
GtsV2CommitChecks >> checkIndex: event findingsDo: aBlock [
	| reasons |
	[ [ reasons := GtsV2IndexChecks check: event frame bytes: event payload decoded segment: event segmentRegistry reader: reader afterStop: foldStopped
			head: head range: range runs: self expectedTypeRuns packs: packs graphs: graphs ]
		on: GtsV2FramingError do: [ :error | GtsV2EnvelopeError signal: 'wrong_length' ] ]
		on: GtsV2EnvelopeError , GtsV2UnknownContentCode do: [ :error |
			"An index that holds a frame type of a later registry version is a frame of unknown type where the fold has not stopped (P2-62)."
			(error isKindOf: GtsV2UnknownContentCode) ifTrue: [ ^ self ].
			aBlock value: #malformed_value value: error messageText value: position value: nil.
			^ self ].
	graphs isComparable ifFalse: [
		(uncomparedDirectories includes: 'graph directory') ifFalse: [ uncomparedDirectories add: 'graph directory' ] ].
	packs isComparable ifFalse: [
		(uncomparedDirectories includes: 'pack-member directory') ifFalse: [
			uncomparedDirectories add: 'pack-member directory' ] ].
	reasons do: [ :reason | aBlock value: #index_claim_failed value: reason value: position value: nil ]
]

{ #category : #validating }
GtsV2CommitChecks >> check: content link: link findingsDo: aBlock [
	| fields expected countMatches root rootMatches |
	fields := content fields: 2.
	expected := range leafCount - 1.
	countMatches := fields next uint = expected.
	root := fields next.
	rootMatches := (root bytesStartingAt: (root byteBodyOfSize: 32)) = range root.
	countMatches ifFalse: [ aBlock value: #commit_count_mismatch value: nil value: position value: expected ].
	rootMatches ifFalse: [ aBlock value: #commit_root_mismatch value: nil value: position value: nil ].
	(countMatches and: [ rootMatches and: [ #(linked healed) includes: link ] ]) ifFalse: [ ^ false ].
	committedFrames := range leafCount.
	tailFrames := 0.
	tailPosition := nil.
	tailOffset := nil.
	^ true
]
