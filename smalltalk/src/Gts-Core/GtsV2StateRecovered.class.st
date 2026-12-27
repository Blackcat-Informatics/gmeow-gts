"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateRecovered,
	#superclass : #Object,
	#instVars : [ 'generation', 'bank', 'invocation', 'request', 'selection', 'identifiers', 'pageGenerations', 'image', 'decisions' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateRecovered class >> generation: generation bank: bank invocation: invocation request: request selection: selection identifiers: identifiers pageGenerations: pageGenerations image: image decisions: decisions [
	"One verified decision. Never substitute a page from another selection."
	^ self new
		setGeneration: generation bank: bank invocation: invocation request: request
		selection: selection identifiers: identifiers pageGenerations: pageGenerations
		image: image decisions: decisions
]

{ #category : #initialization }
GtsV2StateRecovered >> setGeneration: aGeneration bank: aBank invocation: anInvocation request: aRequest selection: aSelection identifiers: ids pageGenerations: written image: bytes decisions: all [
	generation := aGeneration.
	bank := aBank.
	invocation := anInvocation.
	request := aRequest.
	selection := aSelection.
	identifiers := ids.
	pageGenerations := written.
	image := bytes.
	decisions := all
]

{ #category : #accessing }
GtsV2StateRecovered >> generation [
	^ generation
]

{ #category : #accessing }
GtsV2StateRecovered >> bank [
	"The bank, 0 or 1, of the decision."
	^ bank
]

{ #category : #accessing }
GtsV2StateRecovered >> invocation [
	"The invocation identifier of the decision."
	^ invocation
]

{ #category : #accessing }
GtsV2StateRecovered >> request [
	"The digest of the request of the decision."
	^ request
]

{ #category : #accessing }
GtsV2StateRecovered >> selection [
	"The pages that the decision selects, as an integer with one bit for each page; a set bit selects bank 1."
	^ selection
]

{ #category : #accessing }
GtsV2StateRecovered >> identifiers [
	"The identifier of each selected page."
	^ identifiers
]

{ #category : #accessing }
GtsV2StateRecovered >> pageGenerations [
	"The generation at which each selected page was written."
	^ pageGenerations
]

{ #category : #accessing }
GtsV2StateRecovered >> image [
	^ image
]

{ #category : #accessing }
GtsV2StateRecovered >> decisions [
	"An Array of { generation. invocation. request } for every intact decision, oldest first."
	^ decisions
]
