"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2PayloadResult,
	#superclass : #Object,
	#instVars : [ 'state', 'reason', 'count', 'decoded', 'typedFailure', 'inherited', 'deepBytes', 'target', 'resumption' ],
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
GtsV2PayloadResult >> deepBytes [
	"The decoded payload, a CBOR root, when it holds an item deeper than the nesting bound, or nil. The outcome is then provisional until the content phase settles it (P1 6.3a)."
	^ deepBytes
]

{ #category : #accessing }
GtsV2PayloadResult >> deepBytes: bytes [
	deepBytes := bytes
]

{ #category : #'nesting bound' }
GtsV2PayloadResult >> refuseDepth [
	"The refusal of the first item deeper than the bound."
	state := #unchecked.
	reason := 'nesting_depth'.
	count := GtsV2CborWalker nestingLimit + 1.
	decoded := nil.
	typedFailure := nil
]

{ #category : #'nesting bound' }
GtsV2PayloadResult >> failTyped: aReason [
	"The payload is verified, and its typed grammar or its content record fails before the first item deeper than the bound."
	state := #verified.
	reason := nil.
	count := nil.
	decoded := nil.
	typedFailure := aReason
]

{ #category : #'nesting bound' }
GtsV2PayloadResult >> follow: aResult resuming: aBlock [
	"This is the outcome of a stored_reference to a payload whose outcome is provisional. The block answers the outcome of the length, digest and depth checks of the reference over the bytes of its target."
	target := aResult.
	resumption := aBlock.
	self followTarget
]

{ #category : #'nesting bound' }
GtsV2PayloadResult >> followsTarget [
	^ target notNil
]

{ #category : #'nesting bound' }
GtsV2PayloadResult >> followTarget [
	"Take the outcome of the target when it is refused, without a finding of its own, and otherwise run the checks of the reference (P1-40c)."
	| own |
	inherited := target state = #unchecked.
	own := inherited ifTrue: [ target ] ifFalse: [ resumption value ].
	state := own state.
	reason := own reason.
	count := own count.
	typedFailure := inherited ifFalse: [ own typedFailure ].
	deepBytes := inherited ifFalse: [ own deepBytes ]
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
