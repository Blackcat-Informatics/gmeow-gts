"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ForwardLabelling,
	#superclass : #GtsV2ReadLabellingSource,
	#category : #'Gts-Core'
}

{ #category : #labelling }
GtsV2ForwardLabelling >> outcomeOfSegment: ordinal [
	"A read with the access forward runs no own fold and no labelling (P7 3.7, R15 and R18): the content digest is absent and no labelling finding is made."
	^ GtsV2LabellingOutcome digest: nil findings: #()
]

{ #category : #labelling }
GtsV2ForwardLabelling >> outcomeOfFile [
	"A read with the access forward forms no fold of the file (P7 3.7)."
	^ GtsV2LabellingOutcome digest: nil findings: #()
]
