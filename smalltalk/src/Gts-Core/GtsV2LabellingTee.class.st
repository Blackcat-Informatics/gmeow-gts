"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingTee,
	#superclass : #Object,
	#instVars : [ 'meter', 'entries' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingTee class >> on: aMeter [
	"Forward every debit to the meter and keep it, so that a later pass can debit it again."
	^ self new setMeter: aMeter
]

{ #category : #initialization }
GtsV2LabellingTee >> setMeter: aMeter [
	meter := aMeter.
	entries := OrderedCollection new.
	^ self
]

{ #category : #accessing }
GtsV2LabellingTee >> entries [
	^ entries
]

{ #category : #debiting }
GtsV2LabellingTee >> debit: item units: units [
	meter debit: item units: units.
	units > 0 ifTrue: [ entries add: { item. units } ]
]
