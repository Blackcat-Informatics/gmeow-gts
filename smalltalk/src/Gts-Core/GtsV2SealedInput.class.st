"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedInput,
	#superclass : #Object,
	#instVars : [ 'segmentKeys', 'recipientSeeds' ],
	#category : #'Gts-Core'
}

{ #category : #validation }
GtsV2SealedInput class >> segmentKeys: segmentEntries recipientKeys: recipientEntries work: work [
	"Judge a sealing input (P8 4.4) under the tag-9 schedule of P7 2.2. segmentEntries holds { key_id. segment_key } and recipientEntries { suite. recipient_key_id. seed }. Answers the validated input; signals GtsV2SealedInputRefused at the first invalid entry and GtsV2BudgetExhausted at the first debit the credit cannot cover."
	| input seenKeys seenPairs |
	self scan: segmentEntries work: work length: [ :entry |
		1 + (GtsV2WorkBudget headLengthOf: entry first size) + entry first size
			+ (GtsV2WorkBudget headLengthOf: entry second size) + entry second size ].
	input := self new initializeEmpty.
	seenKeys := Set new.
	segmentEntries doWithIndex: [ :entry :index |
		(seenKeys includes: entry first) ifTrue: [
			^ (GtsV2SealedInputRefused reason: 'duplicate_segment_key' index: index - 1) signal ].
		seenKeys add: entry first.
		input segmentKeys at: entry first put: entry second ].
	self scan: recipientEntries work: work length: [ :entry |
		1 + (GtsV2WorkBudget headLengthOf: entry first)
			+ (GtsV2WorkBudget headLengthOf: entry second size) + entry second size
			+ (GtsV2WorkBudget headLengthOf: entry third size) + entry third size ].
	seenPairs := Set new.
	recipientEntries doWithIndex: [ :entry :index | | pair |
		pair := { entry first. entry second }.
		(seenPairs includes: pair) ifTrue: [
			^ (GtsV2SealedInputRefused reason: 'duplicate_recipient_key' index: index - 1) signal ].
		seenPairs add: pair.
		entry first = 1 ifFalse: [
			^ (GtsV2SealedInputRefused reason: 'recipient_key_mismatch' index: index - 1) signal ].
		work
			debit: GtsV2WorkBudget cryptographicResource
			stage: GtsV2WorkBudget keyInputValidationStage
			item: 'recipient_key'
			units: 64 + (GtsV2WorkBudget blocks: entry third size).
		(self identifierOfSuite: entry first seed: entry third) = entry second ifFalse: [
			^ (GtsV2SealedInputRefused reason: 'recipient_key_mismatch' index: index - 1) signal ].
		input recipientSeeds at: pair put: entry third ].
	^ input
]

{ #category : #validation }
GtsV2SealedInput class >> scan: entries work: work length: lengthBlock [
	"The paid scan of one caller list, then its ordering (P7 2.2): 1 + ceil(k / 8) per entry before it is inspected, then R(m) times their sum."
	| total |
	total := 0.
	entries do: [ :entry | | charge |
		charge := 1 + (GtsV2WorkBudget blocks: (lengthBlock value: entry)).
		work debit: GtsV2WorkBudget cryptographicResource stage: GtsV2WorkBudget keyInputValidationStage item: 'key_scan' units: charge.
		total := total + charge ].
	work
		debit: GtsV2WorkBudget cryptographicResource
		stage: GtsV2WorkBudget keyInputValidationStage
		item: 'key_order'
		units: (GtsV2WorkBudget rounds: entries size) * total
]

{ #category : #validation }
GtsV2SealedInput class >> identifierOfSuite: suite seed: seed [
	"H_ctx(recipient_key_id, E([suite, public_key])) of the public key that the seed derives (P8 9.2)."
	^ GtsBlake3 deriveWith: 'gts2 recipient key id' bytes: (GtsCborWriter encode: { suite. GtsV2XWing publicKeyOf: seed })
]

{ #category : #'instance creation' }
GtsV2SealedInput class >> empty [
	^ self new initializeEmpty
]

{ #category : #initialization }
GtsV2SealedInput >> initializeEmpty [
	segmentKeys := Dictionary new.
	recipientSeeds := Dictionary new
]

{ #category : #accessing }
GtsV2SealedInput >> segmentKeys [
	^ segmentKeys
]

{ #category : #accessing }
GtsV2SealedInput >> recipientSeeds [
	^ recipientSeeds
]
