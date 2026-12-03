"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingCall,
	#superclass : #Object,
	#instVars : [ 'fixed', 'entries', 'nested', 'smallestSource', 'refinementUnits', 'fixUnits', 'targetSize', 'attaining', 'weight' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingCall class >> fixed: fixed entries: entries nested: nested smallest: smallest refinement: refinement fix: fix weight: weight [
	"The nodes fixed by a call of the result path, their line encodings, the nested calls in certificate order and the logical size of the certificate."
	^ self new setFixed: fixed entries: entries nested: nested smallest: smallest refinement: refinement fix: fix weight: weight
]

{ #category : #initialization }
GtsV2LabellingCall >> setFixed: aFixed entries: anEntries nested: aNested smallest: aSmallest refinement: aRefinement fix: aFix weight: aWeight [
	fixed := aFixed.
	entries := anEntries.
	nested := aNested.
	smallestSource := aSmallest.
	refinementUnits := aRefinement.
	fixUnits := aFix.
	weight := aWeight.
	targetSize := 0.
	attaining := 0.
	^ self
]

{ #category : #accessing }
GtsV2LabellingCall >> fixed [
	^ fixed
]

{ #category : #accessing }
GtsV2LabellingCall >> entries [
	"The line encodings as { greatest position. encoding }, sorted."
	^ entries
]

{ #category : #accessing }
GtsV2LabellingCall >> nested [
	^ nested
]

{ #category : #accessing }
GtsV2LabellingCall >> smallestSource [
	^ smallestSource
]

{ #category : #accessing }
GtsV2LabellingCall >> weight [
	^ weight
]

{ #category : #accessing }
GtsV2LabellingCall >> targetSize [
	^ targetSize
]

{ #category : #accessing }
GtsV2LabellingCall >> attaining [
	^ attaining
]

{ #category : #accessing }
GtsV2LabellingCall >> withTarget: size attaining: count [
	^ self copy setTarget: size attaining: count
]

{ #category : #initialization }
GtsV2LabellingCall >> setTarget: size attaining: count [
	targetSize := size.
	attaining := count
]

{ #category : #comparing }
GtsV2LabellingCall >> prefix [
	^ { fixed size. entries }
]

{ #category : #comparing }
GtsV2LabellingCall >> compareCertificate: other [
	"The order of the typed certificates of L1 6.3: the prefix, then the nested calls in order, the shorter list first."
	| left right |
	self == other ifTrue: [ ^ 0 ].
	left := self prefix.
	right := other prefix.
	left = right ifFalse: [ ^ GtsV2LabellingOrder compare: left with: right ].
	1 to: (nested size max: other nested size) do: [ :index |
		| order |
		index > nested size ifTrue: [ ^ -1 ].
		index > other nested size ifTrue: [ ^ 1 ].
		order := (nested at: index) compareCertificate: (other nested at: index).
		order = 0 ifFalse: [ ^ order ] ].
	^ 0
]

{ #category : #comparing }
GtsV2LabellingCall >> compareNested: other [
	"The order of nested calls: the certificate, then the smallest source identifier."
	| order |
	order := self compareCertificate: other.
	order = 0 ifFalse: [ ^ order ].
	^ GtsV2LabellingOrder compare: smallestSource with: other smallestSource
]

{ #category : #enumerating }
GtsV2LabellingCall >> preorderDo: aBlock [
	aBlock value: self.
	nested do: [ :call | call preorderDo: aBlock ]
]

{ #category : #accessing }
GtsV2LabellingCall >> orderedNodes [
	"The nodes in final position order within the call."
	| nodes |
	nodes := OrderedCollection new.
	self preorderDo: [ :call | nodes addAll: call fixed ].
	^ nodes
]

{ #category : #accessing }
GtsV2LabellingCall >> certificateBytes [
	"The certificate in preorder (L1 6.4)."
	| stream |
	stream := WriteStream on: (ByteArray new: 256).
	self preorderDo: [ :call |
		stream nextPutAll: (GtsV2LabellingOrder uint64: call fixed size).
		stream nextPutAll: (GtsV2LabellingOrder uint64: call entries size).
		call entries do: [ :entry |
			stream nextPutAll: (GtsV2LabellingOrder uint64: entry first).
			stream nextPutAll: entry second ].
		stream nextPutAll: (GtsV2LabellingOrder uint64: call nested size) ].
	^ stream contents
]
