"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingTerms,
	#superclass : #GtsV2ResolvedTerms,
	#instVars : [ 'typedValues' ],
	#category : #'Gts-Core'
}

{ #category : #accessing }
GtsV2LabellingTerms >> typedValues [
	"The typed values of the dictionary as { pooled term. kind }, in the order the terms were read (P3 6.3, record kind 4)."
	^ typedValues ifNil: [ typedValues := OrderedCollection new ]
]

{ #category : #adding }
GtsV2LabellingTerms >> addPayload: payload values: valueBlock inDoubt: inDoubt canonical: canonical [
	"As the fold of the read resolves a terms payload, and notes each typed value term that resolved: the kind of a value reference is 5 (P3 6.3)."
	| base wires result |
	base := nextId.
	wires := self wireTermsOf: payload.
	result := super addPayload: payload values: valueBlock inDoubt: inDoubt canonical: canonical.
	wires doWithIndex: [ :wire :index |
		wire first >= 6 ifTrue: [
			(self resolvedId: base + index - 1) ifNotNil: [ :ref |
				self typedValues add: { ref. (wire first = 7 ifTrue: [ 5 ] ifFalse: [ wire second first ]). (self valueRecordOf: wire values: valueBlock) } ] ] ].
	^ result
]

{ #category : #adding }
GtsV2LabellingTerms >> valueRecordOf: wire values: valueBlock [
	"The typed value of a term as its record { kind. value } or { 4. seconds. nanoseconds }, a byte value being its octets."
	| parts |
	wire first = 7 ifTrue: [ ^ { 5. (valueBlock value: wire second value: wire third) } ].
	parts := wire second.
	parts first = 5 ifTrue: [ ^ { 5. (parts second bytesStartingAt: parts third) asByteArray } ].
	^ parts asArray
]

{ #category : #rows }
GtsV2LabellingTerms >> resolveCountedRows: columns type: type hiddenBefore: hidden inDoubt: inDoubt [
	"The rows the fold of the read resolves, with the counts of the annotation rows, as { rows. findings. counts }: the counts run with the rows and are nil for any other row."
	| rows counts findings graphs |
	rows := OrderedCollection new.
	counts := OrderedCollection new.
	findings := Set new.
	graphs := columns first.
	1 to: graphs size do: [ :index |
		| graph slots outcome |
		graph := graphs at: index.
		slots := self slotsOf: columns type: type at: index.
		graph ifNotNil: [ slots := slots copyWith: { graph. #(1 3) } ].
		outcome := self resolveSlots: slots hiddenBefore: hidden inDoubt: inDoubt.
		outcome isSymbol
			ifTrue: [ findings add: outcome ]
			ifFalse: [
				| name |
				name := graph ifNotNil: [ outcome last ].
				counts add: (type = 4 ifTrue: [ columns fifth at: index ]).
				rows add: (type
					caseOf: {
						[ 2 ] -> [ { #quad. outcome first. (outcome at: 2). (outcome at: 3). name } ].
						[ 3 ] -> [ { #reifierBinding. outcome first. (outcome at: 2). name } ].
						[ 4 ] -> [ { #annotation. outcome first. (outcome at: 2). (outcome at: 3). name } ].
						[ 5 ] -> [ { #graph. name } ] }) ] ].
	^ { rows. findings. counts }
]
