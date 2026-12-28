"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateMeter,
	#superclass : #Object,
	#instVars : [ 'limits', 'spent', 'opened', 'openedBytes' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateMeter class >> read: read write: write hashed: hashed crypto: crypto [
	"A meter with nothing charged. The ceilings are the maximum cumulative costs, in bytes or primitive calls."
	^ self new setLimits: (Dictionary new
		at: #read put: read;
		at: #write put: write;
		at: #hashed put: hashed;
		at: #crypto put: crypto;
		yourself)
]

{ #category : #initialization }
GtsV2StateMeter >> setLimits: aDictionary [
	limits := aDictionary.
	spent := Dictionary new.
	limits keysDo: [ :name | spent at: name put: 0 ].
	opened := 0.
	openedBytes := 0
]

{ #category : #accounting }
GtsV2StateMeter >> reserve: amounts [
	"Check every amount, an Array of associations from #read, #write, #hashed or #crypto to a count, in order and without charging. Signals GtsV2StateCapacity for the first resource that the amount would exceed."
	amounts do: [ :amount | | total |
		total := (spent at: amount key) + amount value.
		total > (limits at: amount key)
			ifTrue: [ ^ (GtsV2StateCapacity resource: amount key asString requested: total) signal ] ]
]

{ #category : #accounting }
GtsV2StateMeter >> debit: amounts [
	"Check and charge every amount; nothing is charged when one is refused."
	self reserve: amounts.
	amounts do: [ :amount | spent at: amount key put: (spent at: amount key) + amount value ]
]

{ #category : #accounting }
GtsV2StateMeter >> countOpen: protectedBytes [
	"Record one successful protected open of protectedBytes of payload."
	opened := opened + 1.
	openedBytes := openedBytes + protectedBytes
]

{ #category : #accessing }
GtsV2StateMeter >> read [
	^ spent at: #read
]

{ #category : #accessing }
GtsV2StateMeter >> write [
	^ spent at: #write
]

{ #category : #accessing }
GtsV2StateMeter >> hashed [
	^ spent at: #hashed
]

{ #category : #accessing }
GtsV2StateMeter >> crypto [
	^ spent at: #crypto
]

{ #category : #accessing }
GtsV2StateMeter >> opened [
	"The number of successful protected opens."
	^ opened
]

{ #category : #accessing }
GtsV2StateMeter >> openedBytes [
	"The protected payload bytes of the successful opens."
	^ openedBytes
]
