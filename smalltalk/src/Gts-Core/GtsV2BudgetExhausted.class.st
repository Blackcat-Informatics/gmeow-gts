"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2BudgetExhausted,
	#superclass : #Error,
	#instVars : [ 'resource', 'stage', 'nested' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2BudgetExhausted class >> resource: resource stage: stage [
	^ self new setResource: resource stage: stage
]

{ #category : #initialization }
GtsV2BudgetExhausted >> setResource: aResource stage: aStage [
	resource := aResource.
	stage := aStage.
	messageText := 'work budget exhausted: ', (GtsV2WorkBudget nameOfResource: aResource),
		' credit at stage ', aStage printString.
	^ self
]

{ #category : #accessing }
GtsV2BudgetExhausted >> resource [
	^ resource
]

{ #category : #accessing }
GtsV2BudgetExhausted >> stage [
	^ stage
]

{ #category : #accessing }
GtsV2BudgetExhausted >> encoding [
	"The deterministic encoding of the read_stopped variant 1 of P7: the resource of the credit and the stage tag."
	^ GtsCborWriter encode: { 1. resource. stage }
]

{ #category : #accessing }
GtsV2BudgetExhausted >> nested [
	"The diagnostic { blob name. depth. stage option } of a stop inside a nested read of PF-bundle, or nil for a stop of the outer read. It stands beside the read_stopped value and is not part of its encoding."
	^ nested
]

{ #category : #accessing }
GtsV2BudgetExhausted >> nested: aDiagnostic [
	nested := aDiagnostic
]
