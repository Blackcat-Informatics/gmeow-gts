"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateCapacity,
	#superclass : #Error,
	#instVars : [ 'resource', 'requested' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateCapacity class >> resource: name requested: total [
	"A charge or capacity of a state validation refused its request; total is what the refused charge would have made."
	^ self new setResource: name requested: total
]

{ #category : #initialization }
GtsV2StateCapacity >> setResource: name requested: total [
	resource := name.
	requested := total.
	messageText := 'state capacity exceeded: ', name, ' requested ', total printString.
	^ self
]

{ #category : #accessing }
GtsV2StateCapacity >> resource [
	^ resource
]

{ #category : #accessing }
GtsV2StateCapacity >> requested [
	^ requested
]
