"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2WorkBudgetTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #tests }
GtsV2WorkBudgetTest >> testSignatureCreditStopsOrReadsAsRecorded [
	"P7 2.2: the cryptographic credit of the key inputs (tag 9) and of each verification (tag 5), and the caller's signal."
	#( 'read__budget__signature' 'read__budget__signatures-repeated' 'read__budget__cancelled' ) do: [ :name |
		| fixture |
		fixture := STONJSON fromString: ('/workspace/vectors/v2/P7/', name, '.json') asFileReference contents.
		(fixture at: 'cases') do: [ :entry | self assertBudgetCase: entry named: name ] ]
]

{ #category : #private }
GtsV2WorkBudgetTest >> assertBudgetCase: entry named: name [
	| capacity read budget input outcome label |
	label := name, ':', (entry at: 'label').
	capacity := entry at: 'capacity'.
	read := entry at: 'read' ifAbsent: [ Dictionary new ].
	budget := GtsV2WorkBudget
		labelling: (capacity at: 'labelling_units')
		cryptographic: (capacity at: 'cryptographic_units').
	budget recordLedger.
	(read includesKey: 'signal') ifTrue: [ budget cancelledWhen: [ true ] ].
	input := ('/workspace/vectors/v2/P7/', (entry at: 'input_file')) asFileReference
		binaryReadStreamDo: [ :stream | stream upToEnd ].
	outcome := [
		(GtsV2Wire inspect: input
			budget: (GtsV2PayloadBudget withReadLimit: (capacity at: 'decoded_bytes_per_read')))
			typedWireFindingsHeld: ((read at: 'held_keys' ifAbsent: [ #() ]) collect: [ :held |
				{ GtsHex decode: held first. held second. GtsHex decode: held third } ])
			trusted: ((read at: 'trusted_keys' ifAbsent: [ #() ]) collect: [ :key | GtsHex decode: key ])
			work: budget.
		'' ] on: GtsV2BudgetExhausted, GtsV2ReadCancelled do: [ :stop | stop encoding ].
	outcome := GtsHex encode: outcome asByteArray.
	(entry includesKey: 'read_stopped')
		ifTrue: [ self assert: outcome = (entry at: 'read_stopped') description: label, ' stopped ', outcome ]
		ifFalse: [
			self assert: outcome = '' description: label, ' stopped ', outcome.
			self assertLedgerOf: budget matches: (entry at: 'result' ifAbsent: [ nil ]) label: label ]
]

{ #category : #private }
GtsV2WorkBudgetTest >> assertLedgerOf: budget matches: result label: label [
	| keyInput |
	result ifNil: [ ^ self ].
	self assert: (budget spentOf: GtsV2WorkBudget cryptographicResource) = (result at: 'cryptographic_total')
		description: label, ' total ', (budget spentOf: GtsV2WorkBudget cryptographicResource) printString.
	keyInput := result at: 'cryptographic_key_input' ifAbsent: [ ^ self ].
	self assert: ((budget ledger select: [ :debit | debit second = 9 ]) inject: 0 into: [ :sum :debit | sum + debit fourth ])
		= keyInput description: label, ' key input'
]

{ #category : #tests }
GtsV2WorkBudgetTest >> testSortChargeOfFiveKeys [
	"L1 8.6: one sort of keys of logical sizes 8, 24, 40, 40 and 88 is charged R(5) = 3 rounds of 30 units."
	self assert: (GtsV2WorkBudget sortChargeOf: #(8 24 40 40 88)) equals: 90.
	self assert: (GtsV2WorkBudget sortChargeOf: #(8)) equals: 0.
	self assert: (GtsV2WorkBudget sortChargeOf: #()) equals: 0
]

{ #category : #tests }
GtsV2WorkBudgetTest >> testDebitIsRefusedBeforeItSpendsAndNeverBelowZero [
	| budget |
	budget := GtsV2WorkBudget labelling: 5 cryptographic: 0.
	budget debit: 0 stage: 3 item: 'a' units: 5.
	budget debit: 1 stage: 9 item: 'zero' units: 0.
	self assert: (budget remainingOf: 0) equals: 0.
	self should: [ budget debit: 0 stage: 4 item: 'b' units: 1 ] raise: GtsV2BudgetExhausted.
	self assert: (budget remainingOf: 0) equals: 0.
	[ budget debit: 1 stage: 5 item: 'c' units: 1 ] on: GtsV2BudgetExhausted do: [ :stop |
		self assert: stop encoding equals: #[16r83 1 1 5] ]
]

{ #category : #tests }
GtsV2WorkBudgetTest >> testCancellationIsObservedBeforeADebitOfZeroUnits [
	| budget |
	budget := GtsV2WorkBudget unlimited.
	budget cancelledWhen: [ true ].
	[ budget debit: 0 stage: 3 item: 'a' units: 0 ] on: GtsV2ReadCancelled do: [ :stop |
		^ self assert: stop encoding equals: #[16r81 2] ].
	self fail: 'the signal was not observed'
]

{ #category : #tests }
GtsV2WorkBudgetTest >> testContentReadRefusesKeyInputBeforeInspectingFile [
	| read |
	"Reading the non-byte sentinel as a CBOR head would fail before the key refusal."
	read := GtsV2ContentRead on: { Object new }.
	read trusted: { ByteArray new: 32 } held: #().
	read work: (GtsV2WorkBudget labelling: 0 cryptographic: 0).
	[ read result ] on: GtsV2BudgetExhausted do: [ :stop |
		^ self assert: stop encoding equals: #[16r83 1 1 9] ].
	self fail: 'the trusted-key scan did not stop'
]

{ #category : #tests }
GtsV2WorkBudgetTest >> testWholeReadLabelsBeforeVerifyingASignature [
	| directory bytes signed canonical held |
	directory := GtsV2ReadCorpus root / 'P7'.
	signed := (directory / 'read__budget__signature.bin') binaryReadStreamDo: [ :stream | stream upToEnd ].
	bytes := ((directory / 'read__budget__one-quad.bin') binaryReadStreamDo: [ :stream | stream upToEnd ]), signed.
	held := ((((GtsV2ReadCorpus casesOf: directory / 'read__budget__signature.json') first at: 'read') at: 'held_keys')
		collect: [ :entry | GtsV2ReadCorpus decodeHeldKey: entry ]).
	"The key costs 566. The two own folds cost 64 and the file fold costs 79."
	#( #(0 0 3) #(55 0 3) #(64 0 4) #(143 1 5) ) do: [ :boundary |
		| read stop |
		read := GtsV2ContentRead on: bytes.
		read trusted: #() held: held.
		read work: (GtsV2WorkBudget labelling: boundary first cryptographic: 566).
		stop := [ read result. nil ] on: GtsV2BudgetExhausted do: [ :error | error encoding ].
		self assert: stop equals: (GtsCborWriter encode: { 1. boundary second. boundary third }) ].
	canonical := (directory / 'canonical__check__unused-component.with-lines.bin')
		binaryReadStreamDo: [ :stream | stream upToEnd ].
	{ { canonical, signed. #(6 5) }. { signed, canonical. #(5 6) } } do: [ :pair |
		| work read closing |
		work := GtsV2WorkBudget unlimited.
		work recordLedger.
		read := GtsV2ContentRead on: pair first.
		read trusted: #() held: held.
		read work: work.
		read result.
		closing := (work ledger collect: [ :entry | entry second ]) select: [ :stage | #(5 6) includes: stage ].
		self assert: closing asArray equals: pair second ]
]

{ #category : #tests }
GtsV2WorkBudgetTest >> testOrderedInputsKeepTheKeyAdmittedAtItsScan [
	| key observations work read |
	key := ByteArray new: 32.
	work := GtsV2WorkBudget labelling: 0 cryptographic: 6.
	observations := 0.
	work cancelledWhen: [
		observations := observations + 1.
		"The third observation is just before ordering the scanned trusted key."
		observations = 3 ifTrue: [ key at: 1 put: 42 ].
		false ].
	read := GtsV2ContentRead on: #[].
	read trusted: { key } held: #().
	read work: work.
	self assert: read result sixth first equals: { ByteArray new: 32 }.
	self assert: key first equals: 42
]
