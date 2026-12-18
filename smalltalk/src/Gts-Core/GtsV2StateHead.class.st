"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateHead,
	#superclass : #Object,
	#instVars : [ 'instance', 'epoch', 'generation', 'manifest' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateHead class >> instance: instance epoch: epoch generation: generation manifest: manifest [
	"A trusted head: the 32-byte instance, the epoch, the generation and the GtsV2StatePin of the frozen manifest that an independent witness holds."
	^ self new
		setInstance: (GtsV2StateRecord octets: instance) epoch: epoch generation: generation manifest: manifest
]

{ #category : #initialization }
GtsV2StateHead >> setInstance: anInstance epoch: anEpoch generation: aGeneration manifest: aManifest [
	instance := anInstance.
	epoch := anEpoch.
	generation := aGeneration.
	manifest := aManifest
]

{ #category : #accessing }
GtsV2StateHead >> instance [
	^ instance
]

{ #category : #accessing }
GtsV2StateHead >> epoch [
	^ epoch
]

{ #category : #accessing }
GtsV2StateHead >> generation [
	^ generation
]

{ #category : #accessing }
GtsV2StateHead >> manifest [
	^ manifest
]

{ #category : #comparing }
GtsV2StateHead >> compare: current [
	"How this head stands against the trusted head current, which may be nil: #current, #stale, #unknown or #invalid."
	| earlier |
	current ifNil: [ ^ #unknown ].
	instance = current instance ifFalse: [ ^ #invalid ].
	(epoch = current epoch and: [ generation = current generation ]) ifFalse: [
		earlier := epoch < current epoch or: [ epoch = current epoch and: [ generation < current generation ] ].
		^ earlier ifTrue: [ #stale ] ifFalse: [ #unknown ] ].
	^ manifest = current manifest ifTrue: [ #current ] ifFalse: [ #invalid ]
]
