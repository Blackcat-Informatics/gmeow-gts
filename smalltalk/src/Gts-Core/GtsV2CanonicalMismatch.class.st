"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalMismatch,
	#superclass : #Error,
	#instVars : [ 'position', 'check', 'detail' ],
	#category : #'Gts-Core'
}

{ #category : #accessing }
GtsV2CanonicalMismatch >> position: anInteger check: aSymbol [
	position := anInteger.
	check := aSymbol
]

{ #category : #accessing }
GtsV2CanonicalMismatch >> position [ ^ position ]

{ #category : #accessing }
GtsV2CanonicalMismatch >> check [ ^ check ]

{ #category : #accessing }
GtsV2CanonicalMismatch >> detail [
	"For diagnosis: the stored and canonical content and payload of the frame that differs."
	^ detail
]

{ #category : #accessing }
GtsV2CanonicalMismatch >> detail: anArray [ detail := anArray ]
