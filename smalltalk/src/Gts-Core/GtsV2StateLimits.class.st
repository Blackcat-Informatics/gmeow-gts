"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateLimits,
	#superclass : #Object,
	#instVars : [ 'values' ],
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2StateLimits class >> names [
	"The nine ceilings of one pass, in procedure order."
	^ #(#inputBytes #decodedBytes #pages #fields #references #bytesHashed #cryptographicOperations #bytesWritten #recoveryBytes)
]

{ #category : #'instance creation' }
GtsV2StateLimits class >> default [
	"The ceilings of P12-2."
	^ self new setValues: (Dictionary newFromPairs: {
		#inputBytes. 1048576. #decodedBytes. 4194304. #pages. 64. #fields. 128. #references. 256.
		#bytesHashed. 16777216. #cryptographicOperations. 1024. #bytesWritten. 1048576. #recoveryBytes. 1048576 })
]

{ #category : #initialization }
GtsV2StateLimits >> setValues: aDictionary [
	values := aDictionary
]

{ #category : #accessing }
GtsV2StateLimits >> at: name [
	^ values at: name
]

{ #category : #copying }
GtsV2StateLimits >> at: name put: count [
	"The limits with the ceiling name set to count."
	| copy |
	GtsV2StateRecord require: (self class names includes: name).
	copy := values copy.
	copy at: name put: count.
	^ self class new setValues: copy
]
