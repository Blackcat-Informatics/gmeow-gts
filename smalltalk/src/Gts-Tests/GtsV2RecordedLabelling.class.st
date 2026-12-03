"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2RecordedLabelling,
	#superclass : #Object,
	#instVars : [ 'file' ],
	#category : #'Gts-Tests'
}

{ #category : #'instance creation' }
GtsV2RecordedLabelling class >> from: aRecordedReadResult [
	"The canonical results and canonical findings of a read as its vector states them: a stand-in for the canonical check, only for tests of the parts that do not depend on it."
	^ self new setFile: aRecordedReadResult seventh
]

{ #category : #initialization }
GtsV2RecordedLabelling >> setFile: aFileResult [
	file := aFileResult.
	^ self
]

{ #category : #labelling }
GtsV2RecordedLabelling >> decorate: outcome ordinal: ordinal [
	"The outcome of the labelling run of a segment with the recorded canonical result, the recorded canonical_violated findings of the segment and the recorded labelling and canonical findings of its frames."
	| segment byPosition |
	segment := file second at: ordinal + 1 ifAbsent: [ ^ outcome ].
	byPosition := Dictionary new.
	(segment at: 17) do: [ :frame |
		| found |
		found := (frame at: 11) select: [ :finding | #(26 27) includes: finding first ].
		found isEmpty ifFalse: [ byPosition at: frame first put: found asArray ] ].
	outcome addFindings: ((segment at: 18) select: [ :finding | finding first = 27 ]) asArray.
	^ outcome
		canonical: (segment at: 15);
		frameFindings: byPosition;
		yourself
]
