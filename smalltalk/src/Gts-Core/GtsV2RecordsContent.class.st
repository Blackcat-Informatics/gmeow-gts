"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2RecordsContent,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #checking }
GtsV2RecordsContent class >> checkType: type content: content bytes: bytes [
	"Check the records of a bindings (6) or suppression (7) frame as P3 states them before any term is resolved. Signals GtsV2EnvelopeError with the P2 reason of the first violation. For a binding payload the records are read first, then bytes after the one item of the payload are wrong_length, then the count and the pairs of the triple leaves are judged."
	| records count entries |
	type = 7 ifTrue: [
		^ GtsV2RdfSuppression new read: content bytes: bytes dictionary: #() segment: Dictionary new ].
	records := GtsV2RdfSuppression new.
	count := (content fields: 1) next uint.
	entries := GtsV2RdfColumns readItem: bytes with: [ :item |
		| fields leaf |
		fields := item fields: 2.
		leaf := records leaf: fields next.
		records checkReferent: fields next.
		leaf ].
	GtsV2RdfColumns requireCount: count in: entries.
	entries do: [ :leaf | records checkLeaf: leaf ]
]

{ #category : #decoding }
GtsV2RecordsContent class >> entriesOfType: type content: content bytes: bytes [
	"The records of a bindings (6) or suppression (7) frame, after checkType:content:bytes: passed. A binding is { #binding. leaves. referent. false }; a suppression entry is { kind. leaves. referent. hasGraph }, each leaf being a postfix program of GtsV2RdfSuppression and a referent { #blob. algorithm. digest }, { #frame. identifier } or { #state. identifier }. The leaves of a line entry end with its graph when it has one."
	| reader |
	reader := GtsV2RdfSuppression new.
	^ GtsV2RdfColumns readItem: bytes with: [ :item |
		type = 6
			ifTrue: [ self bindingOf: item reader: reader ]
			ifFalse: [ self suppressionOf: item reader: reader ] ]
]

{ #category : #private }
GtsV2RecordsContent class >> bindingOf: item reader: reader [
	| fields leaf |
	fields := item fields: 2.
	leaf := reader leaf: fields next.
	^ { #binding. { leaf }. (self referentOf: fields next). false }
]

{ #category : #private }
GtsV2RecordsContent class >> referentOf: field [
	| fields kind body |
	fields := field fields: 2.
	kind := fields next uint.
	body := fields next.
	kind = 1 ifTrue: [
		| pair |
		pair := body fields: 2.
		^ { #blob. pair next uint. (GtsV2RdfColumns body: pair next size: 32) } ].
	^ { (kind = 2 ifTrue: [ #frame ] ifFalse: [ #state ]). (GtsV2RdfColumns body: body size: 32) }
]

{ #category : #private }
GtsV2RecordsContent class >> suppressionOf: item reader: reader [
	| fields kind target slots arity leaves hasGraph |
	fields := item fields: 2.
	kind := fields next uint.
	target := fields next.
	(#(1 3 4) includes: kind) ifTrue: [ ^ { kind. { reader leaf: target }. nil. false } ].
	kind = 5 ifTrue: [
		| pair |
		pair := target fields: 2.
		^ { kind. #(). { #blob. pair next uint. (GtsV2RdfColumns body: pair next size: 32) }. false } ].
	kind = 8 ifTrue: [
		slots := target fields: 2.
		leaves := { reader leaf: slots next }.
		^ { kind. leaves. (self referentOf: slots next). false } ].
	arity := kind = 6 ifTrue: [ 2 ] ifFalse: [ 3 ].
	slots := target fields: arity + 1.
	leaves := OrderedCollection new.
	arity timesRepeat: [ leaves add: (reader leaf: slots next) ].
	hasGraph := false.
	target := slots next.
	target optionUpTo: target end do: [ :name |
		hasGraph := true.
		leaves add: (reader leaf: name) ].
	^ { kind. leaves asArray. nil. hasGraph }
]
