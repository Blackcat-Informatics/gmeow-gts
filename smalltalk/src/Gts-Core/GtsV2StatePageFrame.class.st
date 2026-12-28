"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StatePageFrame,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2StatePageFrame class >> frameType [
	^ 23
]

{ #category : #validation }
GtsV2StatePageFrame class >> check: content length: length registry: registry reader: reader [
	"The checks of P12-4 that a generic read runs on a page frame whose payload of length bytes has verified: the revision first, then the release, definition pin, bank, coordinate and slot length in order. content is a GtsV2Field. registry is the version of the segment and reader that of the reader. Signals GtsV2EnvelopeError with the reason of the first violation, or GtsV2UnknownContentCode at a revision or a hash algorithm that only a later registry version than the reader's can hold, which makes the frame one of unknown type (P2-62). No slot is opened."
	| fields revision pin name algorithm slotLength |
	fields := content fields: 6.
	revision := fields next uint.
	(registry > reader and: [ revision > 2 ]) ifTrue: [ GtsV2UnknownContentCode signal ].
	self require: revision from: 1 to: 2.
	fields next byteBodyOfSize: 32.
	pin := fields next fields: 2.
	name := pin next fields: 2.
	algorithm := name next uint.
	algorithm = 1 ifFalse: [ GtsV2UnknownContentCode signalCode: algorithm segment: registry reader: reader introduced: 0 ].
	name next byteBodyOfSize: 32.
	pin next uint.
	self require: fields next uint from: 0 to: 1.
	self require: fields next uint from: 0 to: 4096.
	slotLength := fields next uint.
	self require: slotLength from: 9 to: 65872.
	slotLength = length ifFalse: [ GtsV2EnvelopeError signal: 'inconsistent_counts' ]
]

{ #category : #private }
GtsV2StatePageFrame class >> require: value from: least to: greatest [
	(value between: least and: greatest) ifFalse: [ GtsV2EnvelopeError signal: 'out_of_range' ]
]
