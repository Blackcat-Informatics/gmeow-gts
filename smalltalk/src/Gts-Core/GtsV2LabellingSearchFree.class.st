"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingSearchFree,
	#superclass : #Object,
	#instVars : [ 'search', 'meter' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingSearchFree class >> search: aSearch meter: aMeter [
	"The search-free pass of one top component, debited event by event (L1 8.6): a call whose target cell fails a twin test is not descended into and does not complete."
	^ self new setSearch: aSearch meter: aMeter
]

{ #category : #initialization }
GtsV2LabellingSearchFree >> setSearch: aSearch meter: aMeter [
	search := aSearch.
	meter := aMeter
]

{ #category : #running }
GtsV2LabellingSearchFree >> run [
	^ self call: search top
]

{ #category : #running }
GtsV2LabellingSearchFree >> call: startComponent [
	"The completed call of a component, or nil."
	| component smallest refinementUnits fixed |
	component := startComponent.
	smallest := component smallestSource.
	refinementUnits := 0.
	fixed := component singletons.
	fixed isEmpty ifTrue: [
		| target |
		target := GtsV2LabellingOrder sorted: component nodeCells first.
		(self passes: target) ifFalse: [ ^ nil ].
		component := search refinement individualize: component fixed: search positions vertex: target first meter: meter.
		refinementUnits := component refinementUnits.
		fixed := component singletons ].
	^ search positioned: fixed do: [
		| remainder entries fixUnits remaining nested complete weight |
		remainder := search debitFixing: component fixed: fixed meter: meter.
		entries := search entriesOf: component fixed: fixed.
		fixUnits := entries second.
		entries := entries first.
		remainder > 0 ifTrue: [ meter debit: 'split_remainder' units: remainder ].
		remaining := (search nest: component) first.
		nested := OrderedCollection new.
		complete := true.
		remaining do: [ :child |
			| result |
			result := self call: child.
			result ifNil: [ complete := false ] ifNotNil: [ nested add: result ] ].
		complete
			ifFalse: [ nil ]
			ifTrue: [
				weight := search debitCompletion: component entries: entries nested: nested meter: meter.
				GtsV2LabellingCall fixed: fixed entries: entries
					nested: (GtsV2LabellingOrder sorted: nested by: [ :a :b | a compareNested: b ])
					smallest: smallest refinement: refinementUnits fix: fixUnits weight: weight ] ]
]

{ #category : #testing }
GtsV2LabellingSearchFree >> passes: target [
	"Test the smallest member against the others, debiting each test first."
	| index first |
	index := search permutationIndex.
	first := target first.
	2 to: target size do: [ :position |
		| vertex |
		vertex := target at: position.
		(search twinClasses representative: first) = (search twinClasses representative: vertex) ifFalse: [
			meter debit: 'twin_test' units: (index chargeOf: first and: vertex).
			(index transposes: first and: vertex) ifFalse: [ ^ false ].
			search twinClasses join: first with: vertex ] ].
	^ true
]
