"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2PayloadResult,
	#superclass : #Object,
	#instVars : [ 'state', 'reason', 'count', 'decoded', 'typedFailure', 'inherited' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2PayloadResult class >> state: state reason: reason count: count [
	^ self new initializeState: state reason: reason count: count
]

{ #category : #initialization }
GtsV2PayloadResult >> initializeState: aState reason: aReason count: resultCount [
	state := aState.
	reason := aReason.
	count := resultCount.
	^ self
]

{ #category : #accessing }
GtsV2PayloadResult >> state [
	^ state
]

{ #category : #accessing }
GtsV2PayloadResult >> reason [
	^ reason
]

{ #category : #accessing }
GtsV2PayloadResult >> count [
	^ count
]

{ #category : #accessing }
GtsV2PayloadResult >> decoded [
	^ decoded
]

{ #category : #accessing }
GtsV2PayloadResult >> keepDecoded: bytes [
	decoded := bytes.
	^ self
]

{ #category : #accessing }
GtsV2PayloadResult >> typedFailure [
	"The reason of a typed-grammar failure that the bytes before the first too-deep item decide, or nil."
	^ typedFailure
]

{ #category : #accessing }
GtsV2PayloadResult >> typedFailure: aReason [
	typedFailure := aReason
]

{ #category : #accessing }
GtsV2PayloadResult >> markInherited [
	"The result of a stored_reference whose target is unchecked: the finding of the refusal belongs to the target alone (P1-40c)."
	inherited := true
]

{ #category : #testing }
GtsV2PayloadResult >> isInherited [
	^ inherited = true
]
