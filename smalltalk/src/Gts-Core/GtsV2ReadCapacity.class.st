"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ReadCapacity,
	#superclass : #Object,
	#instVars : [ 'values', 'access' ],
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2ReadCapacity class >> fieldNames [
	"The ten counts of the capacity record of P7 1.1, in order; the access follows them."
	^ #( 'stored_bytes_per_frame' 'decoded_bytes_per_frame' 'labelling_units' 'cryptographic_units'
		'labelled_lines' 'decoded_bytes_per_read' 'items_per_read' 'rebuilt_bytes_per_read'
		'formed_bytes_per_read' 'labelled_bytes_per_read' )
]

{ #category : #constants }
GtsV2ReadCapacity class >> accessNames [
	^ #( 'whole' 'forward' 'sparse' )
]

{ #category : #constants }
GtsV2ReadCapacity class >> defaultCount: name [
	"The defaults of a read that states no capacity."
	^ (#( 'labelling_units' 'cryptographic_units' ) includes: name)
		ifTrue: [ GtsV2WorkBudget maximum ]
		ifFalse: [
			(#( 'rebuilt_bytes_per_read' 'formed_bytes_per_read' 'labelled_bytes_per_read' ) includes: name)
				ifTrue: [ 1 bitShift: 37 ]
				ifFalse: [
					name = 'decoded_bytes_per_read'
						ifTrue: [ 1 bitShift: 36 ]
						ifFalse: [ 1 bitShift: 26 ] ] ]
]

{ #category : #'instance creation' }
GtsV2ReadCapacity class >> default [
	^ self fromDictionary: Dictionary new
]

{ #category : #'instance creation' }
GtsV2ReadCapacity class >> fromDictionary: aDictionary [
	"The capacity of a case of the corpus: named counts and the name of the access."
	^ self new setValues: aDictionary
]

{ #category : #'instance creation' }
GtsV2ReadCapacity class >> fromRecord: anArray [
	"The capacity of an encoded read_result."
	| dictionary |
	dictionary := Dictionary new.
	self fieldNames doWithIndex: [ :name :index | dictionary at: name put: (anArray at: index) ].
	dictionary at: 'access' put: (self accessNames at: (anArray at: 11)).
	^ self fromDictionary: dictionary
]

{ #category : #initialization }
GtsV2ReadCapacity >> setValues: aDictionary [
	values := Dictionary new.
	self class fieldNames do: [ :name |
		values at: name put: (aDictionary at: name ifAbsent: [ self class defaultCount: name ]) ].
	access := aDictionary at: 'access' ifAbsent: [ 'whole' ].
	(self class accessNames includes: access)
		ifFalse: [ GtsV2EnvelopeError signal: 'unknown access ', access printString ].
	^ self
]

{ #category : #accessing }
GtsV2ReadCapacity >> at: name [
	^ values at: name
]

{ #category : #accessing }
GtsV2ReadCapacity >> access [
	^ access
]

{ #category : #accessing }
GtsV2ReadCapacity >> record [
	"The capacity of P7 1.1: ten counts and the code of the access."
	^ (self class fieldNames collect: [ :name | values at: name ]) , { self class accessNames indexOf: access }
]

{ #category : #accessing }
GtsV2ReadCapacity >> payloadBudget [
	| budget |
	budget := (GtsV2PayloadBudget withReadLimit: (values at: 'decoded_bytes_per_read'))
		itemLimit: (values at: 'items_per_read');
		storedLimit: (values at: 'stored_bytes_per_frame') frameLimit: (values at: 'decoded_bytes_per_frame');
		formedLimit: (values at: 'formed_bytes_per_read');
		rebuiltLimit: (values at: 'rebuilt_bytes_per_read');
		yourself.
	access = 'forward' ifTrue: [ budget resumeAtResyncOnly ].
	^ budget
]

{ #category : #accessing }
GtsV2ReadCapacity >> workBudget [
	^ GtsV2WorkBudget
		labelling: (values at: 'labelling_units')
		cryptographic: (values at: 'cryptographic_units')
]
