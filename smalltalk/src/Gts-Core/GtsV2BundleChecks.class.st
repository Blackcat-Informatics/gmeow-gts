"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2BundleChecks,
	#superclass : #Object,
	#instVars : [ 'reader', 'terms', 'tree' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2BundleChecks class >> over: aLabellingFolded reader: aContentRead [
	"The checks of PF-bundle over the nested-file terms of the fold of the whole file of an outer read (PF-bundle section 6). Checks 4 and 5 judge the tree of the nested reads that the outer read makes (PF-bundle section 4)."
	^ self new setTerms: (self termsOf: aLabellingFolded) reader: aContentRead
]

{ #category : #constants }
GtsV2BundleChecks class >> depth [
	"The depth Dmax of PF-bundle section 3."
	^ 4
]

{ #category : #constants }
GtsV2BundleChecks class >> size [
	"The size Smax of PF-bundle section 3, in bytes."
	^ 1 bitShift: 32
]

{ #category : #constants }
GtsV2BundleChecks class >> rdfType [
	^ 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type'
]

{ #category : #constants }
GtsV2BundleChecks class >> nestedFileClass [
	^ 'https://w3id.org/gts/pf/bundle#NestedFile'
]

{ #category : #constants }
GtsV2BundleChecks class >> sharedFields [
	"The five per-read counts of the capacity that the outer read and its nested reads share, in the order of GtsV2ContentRead>>usage (PF-bundle-14)."
	^ #( 'items_per_read' 'decoded_bytes_per_read' 'rebuilt_bytes_per_read' 'formed_bytes_per_read' 'labelled_bytes_per_read' )
]

{ #category : #terms }
GtsV2BundleChecks class >> termsOf: aLabellingFolded [
	"The nested-file terms of the default graph of the visible dataset of a fold, each as { kind. blob name or nil. byte source or nil }. The kind is #binding (check 1 fails), #size (check 2), #unavailable (check 3), #unchecked (no verified declaration and one refused or not run: judged by checks 1 and 2 only, PF-bundle-15) or #readable (the read verified or rebuilt the bytes of the blob)."
	| data entries kind nestedFile nodes |
	data := GtsV2ProfileDataset over: aLabellingFolded.
	entries := Dictionary new.
	aLabellingFolded blobEntries do: [ :entry | entries at: entry second put: entry ].
	kind := data iri: self rdfType.
	nestedFile := data iri: self nestedFileClass.
	nestedFile isNil ifTrue: [ ^ #() ].
	nodes := data subjects select: [ :subject |
		(data isNode: subject) and: [ (data objectsOf: subject predicate: kind) includes: nestedFile ] ].
	^ nodes asArray collect: [ :term |
		| referents name entry |
		referents := data referentsOf: term.
		(referents size = 1 and: [ referents first first = #blob ])
			ifFalse: [ { #binding. nil. nil } ]
			ifTrue: [
				name := { referents first second. referents first third }.
				entry := entries at: name ifAbsent: [ nil ].
				(entry notNil and: [ entry third > self size ])
					ifTrue: [ { #size. name. nil } ]
					ifFalse: [
						(entry isNil or: [ entry first not or: [ entry fifth = #incomplete ] ])
							ifTrue: [ { #unavailable. name. nil } ]
							ifFalse: [
								entry fifth = #unchecked
									ifTrue: [ { #unchecked. name. nil } ]
									ifFalse: [
										entry sixth ifNil: [ GtsV2EnvelopeError signal: 'a complete blob of the fold has no verified bytes' ].
										{ #readable. name. entry sixth } ] ] ] ] ]
]

{ #category : #initialization }
GtsV2BundleChecks >> setTerms: found reader: aContentRead [
	terms := found.
	reader := aContentRead
]

{ #category : #checks }
GtsV2BundleChecks >> violationsChecks: checks [
	"PF-bundle checks 1 up to the number of checks that the reader states, as { check. count of terms } for each check that is the first failure of at least one term (PF-bundle-9). The nested reads are made first, so that checks 4 and 5 judge the finished tree."
	| counts found |
	self readTree.
	counts := Dictionary new.
	terms do: [ :term | | check |
		check := self firstFailureOf: term.
		check ifNotNil: [ counts at: check put: (counts at: check ifAbsent: [ 0 ]) + 1 ] ].
	found := OrderedCollection new.
	counts keys asSortedCollection do: [ :check |
		check <= checks ifTrue: [ found add: { check. counts at: check } ] ].
	^ found
]

{ #category : #checks }
GtsV2BundleChecks >> firstFailureOf: term [
	"The first of checks 1 to 5 that a nested-file term fails given the finished tree, or nil when it fails none or is not judged by the later checks (PF-bundle-15)."
	| key node |
	term first = #binding ifTrue: [ ^ 1 ].
	term first = #size ifTrue: [ ^ 2 ].
	term first = #unavailable ifTrue: [ ^ 3 ].
	term first = #unchecked ifTrue: [ ^ nil ].
	key := GtsCborWriter encode: term second.
	"A file below one that fails the condition of check 4 is not enqueued: the tree holds nothing to judge."
	node := tree at: key ifAbsent: [ ^ nil ].
	node third ifNil: [
		node first > self class depth ifTrue: [ ^ 5 ].
		^ GtsV2EnvelopeError signal: 'a readable nested file within the depth bound was not read' ].
	(self below: key holds: [ :each | each third notNil and: [ each third second ] ]) ifTrue: [ ^ nil ].
	node third first ifTrue: [ ^ 4 ].
	^ (self below: key holds: [ :each | each first > self class depth ]) ifTrue: [ 5 ]
]

{ #category : #tree }
GtsV2BundleChecks >> below: key holds: aBlock [
	"Whether the file of a key, or the tree below it, holds a node { depth. name. read or nil } for which aBlock answers true."
	| seen pending |
	seen := Set new.
	pending := OrderedCollection with: key.
	[ pending isEmpty ] whileFalse: [
		| current node |
		current := pending removeLast.
		node := tree at: current ifAbsent: [ nil ].
		(node notNil and: [ (seen includes: current) not ]) ifTrue: [
			seen add: current.
			(aBlock value: node) ifTrue: [ ^ true ].
			node third ifNotNil: [ :read | pending addAll: read third ] ] ].
	^ false
]

{ #category : #tree }
GtsV2BundleChecks >> readTree [
	"Make the nested reads breadth first (PF-bundle section 4): by ascending depth, within a depth by ascending E(name) of the blob name, each distinct blob once, under the allowance that the outer read and all its nested reads share. Each node of the tree maps E(name) to { depth. name. read or nil }, a read being { fails the condition of check 4. capacity-limited. E(name) of each nested file. read_result or nil }."
	| allowance level |
	tree := Dictionary new.
	allowance := self class sharedFields collect: [ :field | reader capacity at: field ].
	self spend: reader usage from: allowance.
	level := Dictionary new.
	self enqueue: terms into: level.
	1 to: self class depth do: [ :depth |
		| following keys |
		following := Dictionary new.
		keys := level keys asSortedCollection: [ :left :right | (GtsCose compareBytes: left with: right) <= 0 ].
		keys do: [ :key |
			(tree includesKey: key) ifFalse: [
				| pair |
				pair := level at: key.
				tree at: key put: { depth. pair first.
					pair second ifNotNil: [ :term | self read: term depth: depth allowance: allowance into: following ] } ] ].
		level := following ].
	level keysAndValuesDo: [ :key :pair | tree at: key ifAbsentPut: [ { self class depth + 1. pair first. nil } ] ].
	reader nestedResults: self nestedRecords
]

{ #category : #tree }
GtsV2BundleChecks >> nestedRecords [
	"The nested_results of the finished tree: { name. depth. read_result } of each nested file that was read, by ascending depth and, within a depth, by ascending E(name) (PF-bundle-12). The result of a nested file of the first generation is nil."
	| keys |
	keys := (tree keys select: [ :key | (tree at: key) third notNil ]) asSortedCollection: [ :left :right |
		| depthLeft depthRight |
		depthLeft := (tree at: left) first.
		depthRight := (tree at: right) first.
		depthLeft = depthRight
			ifTrue: [ (GtsCose compareBytes: left with: right) <= 0 ]
			ifFalse: [ depthLeft < depthRight ] ].
	^ keys asArray collect: [ :key | | node |
		node := tree at: key.
		{ node second. node first. node third fourth } ]
]

{ #category : #tree }
GtsV2BundleChecks >> enqueue: found into: level [
	"Add the nested files of the terms of a file to the next level, keeping for each blob the first readable term, and answer their keys E(name)."
	| children |
	children := OrderedCollection new.
	found do: [ :term |
		term second ifNotNil: [ :name |
			| key |
			key := GtsCborWriter encode: name.
			children add: key.
			(tree includesKey: key) ifFalse: [
				| held |
				held := (level at: key ifAbsentPut: [ { name. nil } ]) second.
				(held isNil and: [ term first = #readable ]) ifTrue: [ level at: key put: { name. term } ] ] ] ].
	^ children asArray
]

{ #category : #tree }
GtsV2BundleChecks >> read: term depth: depth allowance: allowance into: following [
	"The nested read of the blob of a readable term at a depth, under what remains of the shared allowance. A debit that fails or a cancellation inside it carries the diagnostic { name. depth. stage option } beside the read_stopped value and ends the whole traversal."
	| child result notAFile limited children |
	child := reader nestedReadOf: term third value capacity: (self capacityFrom: allowance).
	result := [ child result ]
		on: GtsV2BudgetExhausted, GtsV2ReadCancelled
		do: [ :stop |
			stop nested: { term second. depth. (stop class = GtsV2BudgetExhausted) ifTrue: [ { 2. stop stage } ] ifFalse: [ #(1) ] }.
			stop pass ].
	self spend: child usage from: allowance.
	result
		ifNil: [ notAFile := true. limited := false ]
		ifNotNil: [
			| file |
			file := result at: 7.
			notAFile := self failsCheckFour: file.
			limited := self holdsCapacityFinding: file ].
	children := #().
	(notAFile not and: [ child foldOfFile notNil and: [ self declaresBundle: child wireReport ] ]) ifTrue: [
		children := self enqueue: (self class termsOf: child foldOfFile) into: following ].
	^ { notAFile. limited. children. result }
]

{ #category : #tree }
GtsV2BundleChecks >> failsCheckFour: file [
	"Whether a file_result fails the condition of check 4: not of tag second_generation, no segment, a file finding torn_tail, undelimitable_input or read_failed, or a segment whose header_identifier is absent."
	file first = 2 ifFalse: [ ^ true ].
	file second isEmpty ifTrue: [ ^ true ].
	(file third anySatisfy: [ :finding | #(8 9 10) includes: finding first ]) ifTrue: [ ^ true ].
	^ file second anySatisfy: [ :segment | (segment at: 5) size ~= 2 ]
]

{ #category : #tree }
GtsV2BundleChecks >> holdsCapacityFinding: file [
	"Whether a file_result holds a finding exceeds_capacity of any reason, in its file, segment or frame findings."
	| capacity |
	capacity := [ :findings | findings anySatisfy: [ :finding | finding first = 20 ] ].
	(capacity value: file third) ifTrue: [ ^ true ].
	^ file second anySatisfy: [ :segment |
		(capacity value: (segment at: 18)) or: [ (segment at: 17) anySatisfy: [ :frame | capacity value: frame last ] ] ]
]

{ #category : #tree }
GtsV2BundleChecks >> declaresBundle: report [
	"Whether a segment whose header is readable declares PF-bundle, so that the nested read judges its file under this profile."
	^ (0 to: report segmentCount - 1) anySatisfy: [ :ordinal | (report profileOf: ordinal) = 4 ]
]

{ #category : #allowance }
GtsV2BundleChecks >> spend: usage from: allowance [
	usage doWithIndex: [ :used :index | allowance at: index put: ((allowance at: index) - used max: 0) ]
]

{ #category : #allowance }
GtsV2BundleChecks >> capacityFrom: allowance [
	"The capacity of a nested read (PF-bundle-14): the outer capacity with the five shared counts and the two work credits that remain, and the access whole."
	| values work |
	values := Dictionary new.
	GtsV2ReadCapacity fieldNames do: [ :field | values at: field put: (reader capacity at: field) ].
	self class sharedFields doWithIndex: [ :field :index | values at: field put: (allowance at: index) ].
	work := reader workBudget.
	values at: 'labelling_units' put: (work remainingOf: GtsV2WorkBudget labellingResource).
	values at: 'cryptographic_units' put: (work remainingOf: GtsV2WorkBudget cryptographicResource).
	values at: 'access' put: 'whole'.
	^ GtsV2ReadCapacity fromDictionary: values
]
