"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateView,
	#superclass : #Object,
	#instVars : [ 'hidden', 'omitted', 'denied' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateView class >> hidden: hidden omitted: omitted denied: denied [
	"What the authorized caller can see or fetch, by P4 name digest: the names that the view hides, omits and whose fetch is denied."
	^ self new setHidden: hidden asSet omitted: omitted asSet denied: denied asSet
]

{ #category : #'instance creation' }
GtsV2StateView class >> unrestricted [
	^ self hidden: #() omitted: #() denied: #()
]

{ #category : #initialization }
GtsV2StateView >> setHidden: hiddenSet omitted: omittedSet denied: deniedSet [
	hidden := hiddenSet.
	omitted := omittedSet.
	denied := deniedSet
]

{ #category : #accessing }
GtsV2StateView >> hidden [
	^ hidden
]

{ #category : #accessing }
GtsV2StateView >> omitted [
	^ omitted
]

{ #category : #accessing }
GtsV2StateView >> denied [
	^ denied
]
