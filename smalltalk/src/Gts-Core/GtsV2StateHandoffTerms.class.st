"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateHandoffTerms,
	#superclass : #Object,
	#instVars : [ 'trust', 'head', 'mapping', 'history', 'capacity', 'limits', 'view', 'successorHead', 'effects' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateHandoffTerms class >> trust: trust head: head mapping: mapping history: history [
	"What the procedure leaves to the host. trust is a GtsV2StateTrust. head is the trusted GtsV2StateHead of the source, or nil. mapping is the Array of the authorized GtsV2StateFieldMap rows, or nil. history is a block of a GtsV2StateLayout and a GtsV2StateRecovered that answers the request body that each recovered decision commits to, in the order of the decisions, and signals GtsV2StateInvalid for a decision it does not accept; nil makes no application-level history check. The read capacity, the limits and the view are the defaults, there is no head of the candidate and no dependent effect wait on a switch; the setters change them."
	^ self new setTrust: trust head: head mapping: mapping history: history
]

{ #category : #initialization }
GtsV2StateHandoffTerms >> setTrust: aTrust head: aHead mapping: aMapping history: aHistory [
	trust := aTrust.
	head := aHead.
	mapping := aMapping.
	history := aHistory.
	capacity := GtsV2ReadCapacity default.
	limits := GtsV2StateLimits default.
	view := GtsV2StateView unrestricted.
	effects := 0
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> trust [
	^ trust
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> head [
	^ head
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> mapping [
	^ mapping
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> history [
	^ history
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> capacity [
	"The GtsV2ReadCapacity of each release read."
	^ capacity
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> capacity: aCapacity [
	capacity := aCapacity
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> limits [
	"The GtsV2StateLimits of the pass."
	^ limits
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> limits: someLimits [
	limits := someLimits
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> view [
	"What the authorized caller can see or fetch of the candidate's assets, a GtsV2StateView."
	^ view
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> view: aView [
	view := aView
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> successorHead [
	"A separate trusted head of the candidate. Only it can make the candidate current."
	^ successorHead
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> successorHead: aHead [
	successorHead := aHead
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> effects [
	"The dependent effects that wait on a switch to the candidate."
	^ effects
]

{ #category : #accessing }
GtsV2StateHandoffTerms >> effects: newEffects [
	effects := newEffects
]
