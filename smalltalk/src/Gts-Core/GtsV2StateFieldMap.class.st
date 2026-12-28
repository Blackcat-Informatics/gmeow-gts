"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateFieldMap,
	#superclass : #Object,
	#instVars : [ 'source', 'target', 'publish' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateFieldMap class >> source: source target: target publish: publish [
	"Copies the value of the field with the key source of the old image to the field with the key target of the new one. A non-nil publish names the asset of the candidate's admission that holds the old value; the digest of that asset is stored instead."
	^ self new setSource: source target: target publish: publish
]

{ #category : #initialization }
GtsV2StateFieldMap >> setSource: aSource target: aTarget publish: aName [
	source := aSource.
	target := aTarget.
	publish := aName
]

{ #category : #accessing }
GtsV2StateFieldMap >> source [
	^ source
]

{ #category : #accessing }
GtsV2StateFieldMap >> target [
	^ target
]

{ #category : #accessing }
GtsV2StateFieldMap >> publish [
	^ publish
]
