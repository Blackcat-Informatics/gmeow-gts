"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingTwinClasses,
	#superclass : #Object,
	#instVars : [ 'parent' ],
	#category : #'Gts-Core'
}

{ #category : #initialization }
GtsV2LabellingTwinClasses >> initialize [
	super initialize.
	parent := Dictionary new
]

{ #category : #accessing }
GtsV2LabellingTwinClasses >> representative: node [
	"The least node of the class of the node."
	| current next |
	current := node.
	[ next := parent at: current ifAbsent: [ nil ].
	next notNil ] whileTrue: [
		parent at: next ifPresent: [ :grand | parent at: current put: grand ].
		current := next ].
	^ current
]

{ #category : #joining }
GtsV2LabellingTwinClasses >> join: left with: right [
	| leftRoot rightRoot |
	leftRoot := self representative: left.
	rightRoot := self representative: right.
	leftRoot = rightRoot ifFalse: [ parent at: (leftRoot max: rightRoot) put: (leftRoot min: rightRoot) ]
]
