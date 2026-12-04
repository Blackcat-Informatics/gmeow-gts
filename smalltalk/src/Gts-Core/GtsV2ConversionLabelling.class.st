"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ConversionLabelling,
	#superclass : #Object,
	#instVars : [ 'stop', 'digest', 'meter' ],
	#category : #'Gts-Core'
}

{ #category : #running }
GtsV2ConversionLabelling class >> of: aByteArray capacity: aReadCapacity work: aWorkBudget [
	"The labelling runs of the conversion of a first-generation file (P9 6): the fold of the source is labelled at stage 7, and the compaction takes that run again at stage 8, debiting the cached debits in order. A debit that the labelling credit cannot cover signals GtsV2BudgetExhausted. A source outside the folded subset signals GtsV2ConversionUnsupported; a source over the size or weight capacity ends with the stop source_exceeds_capacity."
	^ self new run: aByteArray capacity: aReadCapacity work: aWorkBudget
]

{ #category : #running }
GtsV2ConversionLabelling >> run: aByteArray capacity: aReadCapacity work: aWorkBudget [
	| folded labelling |
	aWorkBudget boundary.
	folded := (GtsV2ConversionFold fold: aByteArray) folded.
	(folded foldedSize > (aReadCapacity at: 'labelled_lines')
		or: [ folded weight > (aReadCapacity at: 'labelled_bytes_per_read') ])
		ifTrue: [ stop := 'source_exceeds_capacity'. ^ self ].
	meter := GtsV2LabellingMeter budget: aWorkBudget stage: 7.
	labelling := [ GtsV2Labelling label: folded input meter: meter ]
		on: GtsV2LabellingRefused
		do: [ :refusal | stop := 'source_exceeds_capacity'. ^ self ].
	digest := labelling digest.
	(GtsV2LabellingMeter budget: aWorkBudget stage: 8) replay: meter entries
]

{ #category : #accessing }
GtsV2ConversionLabelling >> stop [
	"The reason the conversion ended before compaction, or nil."
	^ stop
]

{ #category : #accessing }
GtsV2ConversionLabelling >> digest [
	"The content digest of the folded source (P3 6.5)."
	^ digest
]

{ #category : #accessing }
GtsV2ConversionLabelling >> entries [
	"The debits of the labelling of step 2 as the meter recorded them."
	^ meter entries
]
