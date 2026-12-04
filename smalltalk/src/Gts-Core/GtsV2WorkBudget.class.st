"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2WorkBudget,
	#superclass : #Object,
	#instVars : [ 'credits', 'remaining', 'cancelled', 'ledger' ],
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2WorkBudget class >> maximum [
	^ 18446744073709551615
]

{ #category : #constants }
GtsV2WorkBudget class >> labellingResource [
	^ 0
]

{ #category : #constants }
GtsV2WorkBudget class >> cryptographicResource [
	^ 1
]

{ #category : #constants }
GtsV2WorkBudget class >> nameOfResource: resource [
	^ #('labelling' 'cryptographic') at: resource + 1
]

{ #category : #constants }
GtsV2WorkBudget class >> signatureVerificationStage [
	^ 5
]

{ #category : #constants }
GtsV2WorkBudget class >> keyInputValidationStage [
	^ 9
]

{ #category : #constants }
GtsV2WorkBudget class >> signatureCharge: algorithm [
	"The base of the verification of one signature, by algorithm tag (P7 2.2)."
	algorithm = 2 ifFalse: [ Error signal: 'Unregistered P6 signature algorithm' ].
	^ 64
]

{ #category : #constants }
GtsV2WorkBudget class >> keyIdentifierCharge: algorithm [
	"The base of the derivation of one held key identifier, by algorithm tag (P7 2.2)."
	algorithm = 2 ifFalse: [ Error signal: 'Unregistered P6 signature algorithm' ].
	^ 64
]

{ #category : #charges }
GtsV2WorkBudget class >> blocks: length [
	^ (length + 7) // 8
]

{ #category : #charges }
GtsV2WorkBudget class >> rounds: items [
	"R(k): ceil(log2 k) for k >= 2 and 0 below."
	^ items >= 2 ifTrue: [ (items - 1) highBit ] ifFalse: [ 0 ]
]

{ #category : #charges }
GtsV2WorkBudget class >> sortChargeOf: sizes [
	"One merge sort of items of the given logical sizes (L1 8.6): R(k) times the sum of 1 + ceil(size / 8)."
	| total |
	total := 0.
	sizes do: [ :size | total := total + 1 + (self blocks: size) ].
	^ (self rounds: sizes size) * total
]

{ #category : #charges }
GtsV2WorkBudget class >> headLengthOf: argument [
	"The length of a deterministic CBOR head that carries the argument."
	argument < 24 ifTrue: [ ^ 1 ].
	argument < 256 ifTrue: [ ^ 2 ].
	argument < 65536 ifTrue: [ ^ 3 ].
	argument < 4294967296 ifTrue: [ ^ 5 ].
	^ 9
]

{ #category : #'instance creation' }
GtsV2WorkBudget class >> labelling: labelling cryptographic: cryptographic [
	^ self new setLabelling: labelling cryptographic: cryptographic
]

{ #category : #'instance creation' }
GtsV2WorkBudget class >> unlimited [
	^ self labelling: self maximum cryptographic: self maximum
]

{ #category : #initialization }
GtsV2WorkBudget >> setLabelling: labelling cryptographic: cryptographic [
	{ labelling. cryptographic } do: [ :credit |
		(credit isInteger and: [ credit between: 0 and: self class maximum ])
			ifFalse: [ Error signal: 'a credit must be an unsigned 64-bit integer' ] ].
	credits := { labelling. cryptographic }.
	remaining := credits copy.
	^ self
]

{ #category : #initialization }
GtsV2WorkBudget >> cancelledWhen: aBlock [
	"The caller's signal: observed before every debit and at every stage boundary."
	cancelled := aBlock
]

{ #category : #initialization }
GtsV2WorkBudget >> recordLedger [
	ledger := OrderedCollection new
]

{ #category : #accessing }
GtsV2WorkBudget >> ledger [
	"The recorded debits as { resource. stage. item. units }, in order, or nil when none are kept."
	^ ledger
]

{ #category : #accessing }
GtsV2WorkBudget >> remainingOf: resource [
	^ remaining at: resource + 1
]

{ #category : #accessing }
GtsV2WorkBudget >> spentOf: resource [
	^ (credits at: resource + 1) - (remaining at: resource + 1)
]

{ #category : #debiting }
GtsV2WorkBudget >> boundary [
	"Observe the caller's signal at a stage boundary."
	(cancelled notNil and: [ cancelled value ]) ifTrue: [ GtsV2ReadCancelled signal ]
]

{ #category : #debiting }
GtsV2WorkBudget >> debit: resource stage: stage item: item units: units [
	"Debit units of one credit before the operation that they measure; a debit the credit cannot cover stops the read."
	self boundary.
	units > (remaining at: resource + 1)
		ifTrue: [ ^ (GtsV2BudgetExhausted resource: resource stage: stage) signal ].
	remaining at: resource + 1 put: (remaining at: resource + 1) - units.
	(ledger notNil and: [ units > 0 ]) ifTrue: [ ledger add: { resource. stage. item. units } ]
]
