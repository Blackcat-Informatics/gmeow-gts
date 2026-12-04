"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ObservedLabellingInput,
	#superclass : #GtsV2LabellingInput,
	#instVars : [ 'operations' ],
	#category : #'Gts-Tests'
}

{ #category : #accessing }
GtsV2ObservedLabellingInput >> operations [
	^ operations ifNil: [ operations := Set new ]
]

{ #category : #accessing }
GtsV2ObservedLabellingInput >> nodeSources [
	self operations add: #rank.
	^ super nodeSources
]

{ #category : #private }
GtsV2ObservedLabellingInput >> topComponents [
	self operations add: #split.
	^ super topComponents
]

{ #category : #private }
GtsV2ObservedLabellingInput >> encodeLine: line ranks: ranks [
	self operations add: line.
	^ super encodeLine: line ranks: ranks
]
