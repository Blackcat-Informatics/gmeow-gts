"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateWork,
	#superclass : #Object,
	#instVars : [ 'limits', 'meter', 'spent' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateWork class >> limits: limits [
	"A pass with nothing charged."
	^ self new setLimits: limits
]

{ #category : #constants }
GtsV2StateWork class >> chargeNames [
	^ #(#inputBytes #decodedBytes #pages #fields #references)
]

{ #category : #initialization }
GtsV2StateWork >> setLimits: aLimits [
	limits := aLimits.
	meter := GtsV2StateMeter
		read: (limits at: #recoveryBytes) write: (limits at: #bytesWritten)
		hashed: (limits at: #bytesHashed) crypto: (limits at: #cryptographicOperations).
	spent := Dictionary new.
	self class chargeNames do: [ :name | spent at: name put: 0 ]
]

{ #category : #accessing }
GtsV2StateWork >> limits [
	^ limits
]

{ #category : #accessing }
GtsV2StateWork >> meter [
	"The meter of the hashing, cryptographic and storage charges."
	^ meter
]

{ #category : #accounting }
GtsV2StateWork >> debit: charge count: count [
	"Charge count to one of #inputBytes, #decodedBytes, #pages, #fields or #references. Signals GtsV2StateCapacity with the total that the charge would make when it exceeds the ceiling; nothing is charged then."
	| total |
	total := (spent at: charge) + count.
	total > (limits at: charge) ifTrue: [
		^ (GtsV2StateCapacity resource: (self nameOf: charge) requested: total) signal ].
	spent at: charge put: total
]

{ #category : #private }
GtsV2StateWork >> nameOf: charge [
	^ (Dictionary newFromPairs: { #inputBytes. 'input_bytes'. #decodedBytes. 'decoded_bytes'. #pages. 'pages'.
		#fields. 'fields'. #references. 'references' }) at: charge ifAbsent: [ charge asString ]
]

{ #category : #accessing }
GtsV2StateWork >> totals [
	"Every total of the pass, as a Dictionary keyed by the names of GtsV2StateLimits class>>names."
	^ Dictionary newFromPairs: {
		#inputBytes. (spent at: #inputBytes). #decodedBytes. (spent at: #decodedBytes).
		#pages. (spent at: #pages). #fields. (spent at: #fields). #references. (spent at: #references).
		#bytesHashed. meter hashed. #cryptographicOperations. meter crypto.
		#bytesWritten. meter write. #recoveryBytes. meter read }
]
