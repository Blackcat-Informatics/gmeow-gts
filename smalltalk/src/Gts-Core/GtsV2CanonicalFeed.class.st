"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalFeed,
	#superclass : #Object,
	#instVars : [ 'report', 'bytes', 'holdsEncoder', 'forward' ],
	#classVars : [ 'ReasonCodes' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2CanonicalFeed class >> report: aWireFindings bytes: input holdsEncoder: aBoolean [
	"The canonical check of the segments of a read, as the canonicalFeed of GtsV2ContentRead: build it once the wire read has run and give it the bytes of the read and whether the reader holds the reference encoder (P7 4.4)."
	^ self new setReport: aWireFindings bytes: input holdsEncoder: aBoolean
]

{ #category : #'instance creation' }
GtsV2CanonicalFeed class >> report: aWireFindings bytes: input holdsEncoder: aBoolean capacity: aReadCapacity [
	"As report:bytes:holdsEncoder:, for a read of the capacity: an access other than whole runs no canonical check of a claimed segment (P7 3.7)."
	^ (self report: aWireFindings bytes: input holdsEncoder: aBoolean) forward: aReadCapacity access ~= 'whole'
]

{ #category : #constants }
GtsV2CanonicalFeed class >> reasonCodes [
	^ ReasonCodes ifNil: [ ReasonCodes := Dictionary new
		at: #header put: 65; at: #frame_sequence put: 66; at: #terms put: 67; at: #rows put: 68; at: #value_region put: 69;
		at: #blob_region put: 70; at: #bindings put: 71; at: #suppression put: 72; at: #commit put: 73; at: #index put: 74;
		at: #labelling put: 75; at: #content_digest put: 76; yourself ]
]

{ #category : #initialization }
GtsV2CanonicalFeed >> setReport: aWireFindings bytes: input holdsEncoder: aBoolean [
	report := aWireFindings.
	bytes := input.
	holdsEncoder := aBoolean.
	forward := false
]

{ #category : #initialization }
GtsV2CanonicalFeed >> forward: aBoolean [
	forward := aBoolean
]

{ #category : #decorating }
GtsV2CanonicalFeed >> decorate: outcome ordinal: ordinal [
	"The outcome with the canonical_result record of the segment and the canonical_violated finding of its first difference: on the frame at that position, or on the segment when the position names a missing item (P7 4.6)."
	| check result |
	(report segmentFact: #claimsCanonical at: ordinal) ifFalse: [ ^ outcome ].
	forward ifTrue: [ outcome canonical: GtsV2CanonicalCheck accessNotChecked. ^ outcome ].
	report fileEnd = 7 ifTrue: [ outcome canonical: GtsV2CanonicalCheck itemLimit. ^ outcome ].
	check := GtsV2CanonicalCheck report: report bytes: bytes ordinal: ordinal outcome: outcome holdsEncoder: holdsEncoder.
	result := check result.
	outcome canonical: result.
	check difference ifNotNil: [ :found |
		| record |
		record := { 27. { 2. (self class reasonCodes at: found first) }. #(1). { 2. found second }. #(1). #(1). #(1) }.
		((report frameWireFieldsAt: ordinal) anySatisfy: [ :fields | fields first = found second ])
			ifTrue: [ outcome frameFindings: (Dictionary new at: found second put: { record }; yourself) ]
			ifFalse: [ outcome addFindings: { record } ] ].
	^ outcome
]
