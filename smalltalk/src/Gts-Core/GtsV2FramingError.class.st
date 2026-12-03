"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2FramingError,
	#superclass : #Error,
	#instVars : [ 'refusedAt' ],
	#category : #'Gts-Core'
}

{ #category : #accessing }
GtsV2FramingError >> refusedAt [
	"For the reason nesting_depth, the zero-based offset of the first byte of the refused item."
	^ refusedAt
]

{ #category : #accessing }
GtsV2FramingError >> refusedAt: offset [
	refusedAt := offset
]
