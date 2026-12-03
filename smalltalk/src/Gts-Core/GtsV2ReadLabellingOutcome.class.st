"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ReadLabellingOutcome,
	#superclass : #Object,
	#instVars : [ 'digest', 'findings', 'canonical', 'frameFindings' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2ReadLabellingOutcome class >> digest: aByteArrayOrNil findings: records [
	^ self new setDigest: aByteArrayOrNil findings: records
]

{ #category : #initialization }
GtsV2ReadLabellingOutcome >> setDigest: aByteArrayOrNil findings: records [
	digest := aByteArrayOrNil.
	findings := records.
	^ self
]

{ #category : #accessing }
GtsV2ReadLabellingOutcome >> digest [
	"The content digest of the fold that was labelled, or nil when the labelling was refused or stopped."
	^ digest
]

{ #category : #accessing }
GtsV2ReadLabellingOutcome >> findings [
	"The P7 finding records that the labelling of the fold adds (labelling_refused and its kin), unordered."
	^ findings
]

{ #category : #accessing }
GtsV2ReadLabellingOutcome >> addFindings: records [
	findings := findings , records
]

{ #category : #accessing }
GtsV2ReadLabellingOutcome >> canonical [
	"The canonical_result record of the segment when the labelling source judges the canonical claim too, or nil."
	^ canonical
]

{ #category : #accessing }
GtsV2ReadLabellingOutcome >> canonical: aCanonicalResultRecord [
	canonical := aCanonicalResultRecord
]

{ #category : #accessing }
GtsV2ReadLabellingOutcome >> frameFindingsAt: position [
	"The findings that the canonical check of the segment adds to the frame at an item position, unordered."
	^ frameFindings ifNil: [ #() ] ifNotNil: [ :found | found at: position ifAbsent: [ #() ] ]
]

{ #category : #accessing }
GtsV2ReadLabellingOutcome >> frameFindings: aDictionary [
	frameFindings := aDictionary
]

{ #category : #accessing }
GtsV2ReadLabellingOutcome >> digestOption [
	^ digest ifNil: [ #(1) ] ifNotNil: [ { 2. digest } ]
]
