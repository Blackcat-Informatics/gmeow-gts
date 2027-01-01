"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2PayloadBudget,
	#superclass : #Object,
	#instVars : [ 'storedLimit', 'frameLimit', 'readLimit', 'itemLimit', 'total', 'exhausted', 'formedLimit', 'formed', 'formedExhausted', 'rebuiltLimit', 'registryVersion', 'resumesAtParity' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2PayloadBudget class >> withReadLimit: bytes [
	^ self new readLimit: bytes
]

{ #category : #initialization }
GtsV2PayloadBudget >> initialize [
	super initialize.
	storedLimit := 1 bitShift: 26.
	frameLimit := 1 bitShift: 26.
	readLimit := 1 bitShift: 36.
	itemLimit := 1 bitShift: 26.
	total := 0.
	exhausted := false.
	formedLimit := 1 bitShift: 37.
	formed := 0.
	formedExhausted := false.
	rebuiltLimit := 1 bitShift: 37.
	registryVersion := 1.
	resumesAtParity := true
]

{ #category : #initialization }
GtsV2PayloadBudget >> readLimit: bytes [
	readLimit := bytes.
	^ self
]

{ #category : #accessing }
GtsV2PayloadBudget >> readLimit [
	^ readLimit
]

{ #category : #accessing }
GtsV2PayloadBudget >> itemLimit [
	^ itemLimit
]

{ #category : #initialization }
GtsV2PayloadBudget >> itemLimit: limit [
	itemLimit := limit.
	^ self
]

{ #category : #initialization }
GtsV2PayloadBudget >> storedLimit: stored frameLimit: decoded [
	storedLimit := stored.
	frameLimit := decoded.
	^ self
]

{ #category : #initialization }
GtsV2PayloadBudget >> formedLimit: limit [
	formedLimit := limit.
	^ self
]

{ #category : #accessing }
GtsV2PayloadBudget >> rebuiltLimit [
	^ rebuiltLimit
]

{ #category : #initialization }
GtsV2PayloadBudget >> rebuiltLimit: limit [
	rebuiltLimit := limit.
	^ self
]

{ #category : #initialization }
GtsV2PayloadBudget >> registryVersion: version [
	"The registry version the reader declares. From version 3 the nesting bound applies."
	registryVersion := version
]

{ #category : #accessing }
GtsV2PayloadBudget >> registryVersion [
	^ registryVersion
]

{ #category : #initialization }
GtsV2PayloadBudget >> resumeAtResyncOnly [
	"The access forward resumes at no parity frame (P5 7.1)."
	resumesAtParity := false
]

{ #category : #accessing }
GtsV2PayloadBudget >> keptPrefix [
	"The bytes of an item that a read with the access forward keeps for the search of a resync item (P7 3.8), or nil for a read that keeps its input."
	^ resumesAtParity ifFalse: [ storedLimit + 4096 ]
]

{ #category : #testing }
GtsV2PayloadBudget >> resumesAtParity [
	^ resumesAtParity
]

{ #category : #accessing }
GtsV2PayloadBudget >> decodedTotal [
	"The bytes the read decoded and counted against decoded_bytes_per_read."
	^ total
]

{ #category : #accessing }
GtsV2PayloadBudget >> formedTotal [
	"The bytes of front-coded text the read formed and counted against formed_bytes_per_read."
	^ formed
]

{ #category : #testing }
GtsV2PayloadBudget >> boundsNesting [
	^ registryVersion >= 3
]

{ #category : #validation }
GtsV2PayloadBudget >> admitFormed: charge [
	| sum |
	sum := formed + charge.
	(formedExhausted or: [ sum > formedLimit ]) ifTrue: [
		formedExhausted := true.
		^ sum min: 18446744073709551615 ].
	formed := sum.
	^ nil
]

{ #category : #validation }
GtsV2PayloadBudget >> decodedExhausted [
	^ exhausted
]

{ #category : #validation }
GtsV2PayloadBudget >> admitResync [
	^ self admit: 4096 stored: 0 content: 0 signatures: 0
]

{ #category : #validation }
GtsV2PayloadBudget >> admit: length stored: storedSize content: contentSize signatures: signaturesSize [
	exhausted ifTrue: [ ^ self chargeDecoded: length ].
	storedSize > storedLimit ifTrue: [ ^ self unchecked: 'stored_size' count: storedSize ].
	contentSize > storedLimit ifTrue: [ ^ self unchecked: 'stored_size' count: contentSize ].
	signaturesSize > storedLimit ifTrue: [ ^ self unchecked: 'stored_size' count: signaturesSize ].
	^ self admitDecoded: length
]

{ #category : #validation }
GtsV2PayloadBudget >> admitDecoded: length [
	"P8 7.2 step 9 checks the inner decoded size before the shared total. Stored lengths belong to the container."
	length > frameLimit ifTrue: [ ^ self unchecked: 'decoded_size' count: length ].
	^ self chargeDecoded: length
]

{ #category : #private }
GtsV2PayloadBudget >> chargeDecoded: length [
	| sum |
	sum := total + length.
	(exhausted or: [ sum > readLimit ]) ifTrue: [
		exhausted := true.
		^ self unchecked: 'total_decoded' count: (sum min: 18446744073709551615) ].
	total := sum.
	^ nil
]

{ #category : #private }
GtsV2PayloadBudget >> unchecked: reason count: count [
	^ GtsV2PayloadResult state: #unchecked reason: reason count: count
]

{ #category : #accessing }
GtsV2PayloadBudget >> sealedStoredLimit [
	^ storedLimit
]

{ #category : #accessing }
GtsV2PayloadBudget >> sealedFrameLimit [
	^ frameLimit
]

{ #category : #copying }
GtsV2PayloadBudget >> sealedFreshCopy [
	"A budget with the same limits and no total decoded length counted yet."
	^ ((GtsV2PayloadBudget withReadLimit: readLimit) storedLimit: storedLimit frameLimit: frameLimit)
		itemLimit: itemLimit;
		rebuiltLimit: rebuiltLimit;
		formedLimit: formedLimit;
		registryVersion: registryVersion;
		yourself
]
