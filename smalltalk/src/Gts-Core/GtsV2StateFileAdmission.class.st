"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateFileAdmission,
	#superclass : #Object,
	#instVars : [ 'release', 'length', 'immutableLength', 'segmentKey', 'pageKey', 'epoch', 'generation', 'predecessor', 'assets', 'slots', 'terminalCommit', 'selectedImage', 'manifest', 'namespace' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateFileAdmission class >> release: release length: length immutableLength: immutableLength segmentKey: segmentKey pageKey: pageKey epoch: epoch generation: generation predecessor: predecessor assets: assets slots: slots terminalCommit: terminalCommit selectedImage: selectedImage manifest: manifest namespace: namespace [
	"Independently admitted facts about one working file. release and terminalCommit are 32-byte identifiers; length and immutableLength the extents of the file and of its immutable prefix; segmentKey the pair { key identifier. segment key } of the release; pageKey the GtsV2StateProtection of the working segment; predecessor the Array of the GtsV2StatePin of the preceding definition and of its frozen manifest; assets an Array of associations from the asset name to its GtsV2StatePin, in the order the caller states them; slots the GtsV2StateSlotListing of each slot in physical order; selectedImage and manifest GtsV2StatePin. Each key of assets names its member by the prefix namespace, as an IRI."
	^ self new
		setRelease: (GtsV2StateRecord octets: release) length: length immutableLength: immutableLength
		segmentKey: segmentKey pageKey: pageKey epoch: epoch generation: generation
		predecessor: predecessor assets: assets slots: slots
		terminalCommit: (GtsV2StateRecord octets: terminalCommit)
		selectedImage: selectedImage manifest: manifest namespace: namespace
]

{ #category : #initialization }
GtsV2StateFileAdmission >> setRelease: aRelease length: aLength immutableLength: anImmutableLength segmentKey: aSegmentKey pageKey: aPageKey epoch: anEpoch generation: aGeneration predecessor: aPredecessor assets: someAssets slots: someSlots terminalCommit: aCommit selectedImage: anImage manifest: aManifest namespace: aNamespace [
	release := aRelease.
	length := aLength.
	immutableLength := anImmutableLength.
	segmentKey := aSegmentKey.
	pageKey := aPageKey.
	epoch := anEpoch.
	generation := aGeneration.
	predecessor := aPredecessor.
	assets := someAssets.
	slots := someSlots.
	terminalCommit := aCommit.
	selectedImage := anImage.
	manifest := aManifest.
	namespace := aNamespace
]

{ #category : #accessing }
GtsV2StateFileAdmission >> release [
	"The identifier of the release commit."
	^ release
]

{ #category : #accessing }
GtsV2StateFileAdmission >> length [
	"The length of the whole file."
	^ length
]

{ #category : #accessing }
GtsV2StateFileAdmission >> immutableLength [
	"The length of the immutable prefix."
	^ immutableLength
]

{ #category : #accessing }
GtsV2StateFileAdmission >> segmentKey [
	"The segment key of the release as { key identifier. segment key }."
	^ segmentKey
]

{ #category : #accessing }
GtsV2StateFileAdmission >> pageKey [
	"The page secret of the working segment."
	^ pageKey
]

{ #category : #accessing }
GtsV2StateFileAdmission >> epoch [
	^ epoch
]

{ #category : #accessing }
GtsV2StateFileAdmission >> generation [
	"The generation of the selected decision."
	^ generation
]

{ #category : #accessing }
GtsV2StateFileAdmission >> predecessor [
	"The pins of the preceding definition and frozen manifest."
	^ predecessor
]

{ #category : #accessing }
GtsV2StateFileAdmission >> assets [
	"The required assets as associations from name to GtsV2StatePin, in the order the caller states them."
	^ assets
]

{ #category : #accessing }
GtsV2StateFileAdmission >> slots [
	^ slots
]

{ #category : #accessing }
GtsV2StateFileAdmission >> terminalCommit [
	"The identifier of the closing commit frame."
	^ terminalCommit
]

{ #category : #accessing }
GtsV2StateFileAdmission >> selectedImage [
	^ selectedImage
]

{ #category : #accessing }
GtsV2StateFileAdmission >> manifest [
	"The pin of the frozen manifest of the file."
	^ manifest
]

{ #category : #accessing }
GtsV2StateFileAdmission >> namespace [
	^ namespace
]

{ #category : #accessing }
GtsV2StateFileAdmission >> asset: name [
	"The pin admitted for the asset name. Signals GtsV2StateInvalid when the admission names no such asset."
	^ (assets detect: [ :each | each key = name ] ifNone: [ ^ GtsV2StateInvalid reason: 'the admission names no such asset' ]) value
]
