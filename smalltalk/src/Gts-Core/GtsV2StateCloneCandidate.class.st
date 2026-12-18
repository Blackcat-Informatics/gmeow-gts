"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateCloneCandidate,
	#superclass : #Object,
	#instVars : [ 'definition', 'sourceInstance', 'predecessor', 'sourceKey', 'frozen', 'assets', 'key' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateCloneCandidate class >> definition: definition sourceInstance: sourceInstance predecessor: predecessor sourceKey: sourceKey frozen: frozen assets: assets key: key [
	"A writable clone of a frozen image and the facts that judge it. definition is the encoded definition of the clone, sourceInstance the instance of the source, predecessor the Array of the GtsV2StatePin of the source's definition and of its frozen manifest, sourceKey the page GtsV2StateProtection of the source, frozen the frozen image, assets a Dictionary from GtsV2StatePin to every body that the clone's definition names and key the clone's own GtsV2StateProtection."
	^ self new
		setDefinition: definition sourceInstance: sourceInstance predecessor: predecessor
		sourceKey: sourceKey frozen: frozen assets: assets key: key
]

{ #category : #initialization }
GtsV2StateCloneCandidate >> setDefinition: aDefinition sourceInstance: anInstance predecessor: pins sourceKey: aSourceKey frozen: anImage assets: someAssets key: aKey [
	definition := aDefinition.
	sourceInstance := anInstance.
	predecessor := pins.
	sourceKey := aSourceKey.
	frozen := anImage.
	assets := someAssets.
	key := aKey
]

{ #category : #accessing }
GtsV2StateCloneCandidate >> definition [
	^ definition
]

{ #category : #accessing }
GtsV2StateCloneCandidate >> sourceInstance [
	^ sourceInstance
]

{ #category : #accessing }
GtsV2StateCloneCandidate >> predecessor [
	^ predecessor
]

{ #category : #accessing }
GtsV2StateCloneCandidate >> sourceKey [
	^ sourceKey
]

{ #category : #accessing }
GtsV2StateCloneCandidate >> frozen [
	^ frozen
]

{ #category : #accessing }
GtsV2StateCloneCandidate >> assets [
	^ assets
]

{ #category : #accessing }
GtsV2StateCloneCandidate >> key [
	^ key
]
