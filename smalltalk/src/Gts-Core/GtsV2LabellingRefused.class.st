"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingRefused,
	#superclass : #Error,
	#instVars : [ 'kind', 'reason' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingRefused class >> kind: aKind reason: aReason [
	"An L1 input refusal: the kind (input, graph, width) and its reason."
	^ self new setKind: aKind reason: aReason
]

{ #category : #initialization }
GtsV2LabellingRefused >> setKind: aKind reason: aReason [
	kind := aKind.
	reason := aReason.
	messageText := 'labelling refused: ', aKind, ' (', aReason, ')'.
	^ self
]

{ #category : #accessing }
GtsV2LabellingRefused >> kind [
	^ kind
]

{ #category : #accessing }
GtsV2LabellingRefused >> reason [
	^ reason
]
