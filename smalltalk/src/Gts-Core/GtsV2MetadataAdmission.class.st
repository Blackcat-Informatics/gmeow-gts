"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2MetadataAdmission,
	#superclass : #Object,
	#instVars : [ 'registry', 'reader', 'headerOffset', 'ordinary', 'items', 'summaryEnd', 'sourceEnds', 'pending', 'closed', 'claims' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2MetadataAdmission class >> openedBy: event reader: version [
	"The generic reader checks of the summary, executable, source_index and certification frames of one segment (P5 4.5, P12-4, P5 4.7, P11 1.1), for a reader that implements the registry version. Nil where the segment or the reader is older than registry version 3, which defines the types."
	(event effectiveIdentifier notNil and: [ event opener notNil and: [ (event opener registry min: version) >= 3 ] ])
		ifFalse: [ ^ nil ].
	^ self new setOpener: event reader: version
]

{ #category : #initialization }
GtsV2MetadataAdmission >> setOpener: event reader: version [
	registry := event opener registry.
	reader := version.
	ordinary := 0.
	items := 0.
	summaryEnd := 0.
	sourceEnds := Dictionary new.
	(event kind = #header and: [ event offset > 0 and: [ event opener isMinimal and: [ registry = 3 ] ] ])
		ifTrue: [ headerOffset := event offset ]
]

{ #category : #testing }
GtsV2MetadataAdmission >> judges: event [
	^ #(20 22 24 26) includes: event frameType
]

{ #category : #judging }
GtsV2MetadataAdmission >> outcomeOf: event [
	"The reason of the first violation of the content record and then the decoded payload of a frame that the wire checks leave readable, #unknown at a value of a later registry version, or nil. An interval is admitted only when every check holds."
	^ self outcomeOf: event payload: event payload decoded refusedAt: nil
]

{ #category : #judging }
GtsV2MetadataAdmission >> outcomeOf: event payload: bytes refusedAt: position [
	"As outcomeOf: over the decoded payload, of which no byte at the one-based position of an item deeper than the nesting bound or after it is read; nil when no violation comes first (P1 6.3a). Such a payload never completes, so it admits nothing."
	^ GtsV2WireEvent outcomeOf: [ self admit: event payload: bytes refusedAt: position ] before: position
]

{ #category : #private }
GtsV2MetadataAdmission >> admit: event payload: bytes refusedAt: position [
	| content payload claim entries |
	content := self grammarOver: event frame content encodedBytes refusedAt: nil.
	payload := self grammarOver: bytes refusedAt: position.
	event frameType = 22 ifTrue: [
		claim := content summaryContentBefore: ordinary from: summaryEnd.
		entries := payload summary.
		summaryEnd := claim last.
		claims := { #summary. claim first. claim last. entries }.
		^ nil ].
	event frameType = 24 ifTrue: [
		content executableContent.
		payload executable.
		^ nil ].
	event frameType = 26 ifTrue: [
		claim := content sourceIndexContentBefore: ordinary from: sourceEnds.
		payload sourceGroupsOf: claim first from: claim second to: claim last.
		sourceEnds at: claim first put: claim last.
		claims := { #source. claim second. claim last. claim first. bytes }.
		^ nil ].
	(headerOffset notNil and: [ items = 0 ]) ifFalse: [ GtsV2EnvelopeError signal: 'forbidden_combination' ].
	payload certificationAt: headerOffset.
	pending := event.
	^ nil
]

{ #category : #accessing }
GtsV2MetadataAdmission >> takeClaims [
	"The claims of the summary or source_index that the last judgement admitted, once, or nil: { #summary. first. end. entries } or { #source. first. end. family. payload }."
	| taken |
	taken := claims.
	claims := nil.
	^ taken
]

{ #category : #private }
GtsV2MetadataAdmission >> grammarOver: bytes refusedAt: position [
	^ GtsV2MetadataGrammar on: bytes refusedAt: position registry: registry reader: reader
]

{ #category : #observing }
GtsV2MetadataAdmission >> observe: event [
	"Advance over one item of the segment, after its judgement."
	items := items + 1.
	(event frame notNil and: [ event frame isTransparent not and: [ event effectiveIdentifier notNil ] ])
		ifTrue: [ ordinary := ordinary + 1 ].
	(pending notNil and: [ pending ~~ event ]) ifTrue: [
		closed := closed isNil and: [ self closesCarrier: event ] ]
]

{ #category : #private }
GtsV2MetadataAdmission >> closesCarrier: event [
	"P11 1.1, step 4: a plain unsigned commit with an empty payload and the count one."
	| envelope |
	envelope := event frame.
	^ event frameType = 14 and: [ envelope problem isNil and: [
		envelope payload sealedStorageTag = 1 and: [ envelope payload sealedDecodedLength = 0 and: [
			envelope signatureRecords list hasNext not and: [ (envelope content fields: 2) next uint = 1 ] ] ] ] ]
]

{ #category : #observing }
GtsV2MetadataAdmission >> misplacedCertification [
	"At the end of the segment, the admitted certification that its closing commit does not follow as the last item, or nil."
	^ closed = true ifFalse: [ pending ]
]
