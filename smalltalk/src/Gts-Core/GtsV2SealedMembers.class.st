"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedMembers,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #parsing }
GtsV2SealedMembers class >> entriesOf: payload content: content ordinal: ordinal [
	"The member entries of a sealed member index (P8 8.3) judged by P8-43: the payload is E of list(member_entry) with every entry typed, entry_count equals the length of the list, first is below the frame's ordinal, and the entries stand in order without repetition. Answers { first. entries } with entries as { unit digest. pack ordinal. member index }, or signals GtsV2EnvelopeError with the reason of the first violation."
	^ self entriesOf: payload content: content ordinal: ordinal refusedAt: nil
]

{ #category : #parsing }
GtsV2SealedMembers class >> entriesOf: payload content: content ordinal: ordinal refusedAt: refusal [
	"As entriesOf:content:ordinal:. A refusal is nil or the one-based position of the first byte of an item at depth NESTING_LIMIT + 1 in the payload: a violation that the bytes before it decide is signalled as a GtsV2EnvelopeError, and otherwise this signals a GtsV2FramingError (P1 6.3a, shallow findings)."
	| walker finish whole list entries fields first count |
	fields := (GtsV2Field
		walker: (GtsV2CborWalker on: content)
		from: 1
		to: content size + 1) fields: 2.
	first := fields next uint.
	count := fields next uint.
	walker := refusal
		ifNil: [ GtsV2CborWalker on: payload ]
		ifNotNil: [ GtsV2CborWalker on: payload refusedAt: refusal ].
	finish := [ walker itemEndAt: 1 limit: payload size + 1 ]
		on: GtsV2FramingError
		do: [ :error | GtsV2EnvelopeError signal: (error messageText = 'torn_tail' ifTrue: [ 'wrong_length' ] ifFalse: [ 'wrong_type' ]) ].
	whole := GtsV2Field walker: walker from: 1 to: finish.
	whole checkGrammarUpTo: finish.
	(finish = (payload size + 1) or: [ finish = refusal ]) ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	list := whole list.
	entries := OrderedCollection new.
	[ list hasNext ] whileTrue: [ | entry |
		entry := list next fields: 3.
		entries add: {
			GtsV2SealedTyped bytes: entry next size: 32.
			entry next uint.
			entry next uint } ].
	refusal ifNotNil: [ GtsV2FramingError new refusedAt: refusal - 1; signal: 'nesting_depth' ].
	count = entries size ifFalse: [ GtsV2EnvelopeError signal: 'inconsistent_counts' ].
	first >= ordinal ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ].
	entries overlappingPairsDo: [ :before :after |
		(self entry: before precedes: after) ifFalse: [ GtsV2EnvelopeError signal: 'unordered_or_repeated' ] ].
	^ { first. entries asArray }
]

{ #category : #private }
GtsV2SealedMembers class >> entry: left precedes: right [
	"Strictly ascending on the digest bytes, then the pack ordinal, then the member index."
	1 to: 32 do: [ :index |
		(left first at: index) = (right first at: index) ifFalse: [ ^ (left first at: index) < (right first at: index) ] ].
	left second = right second ifFalse: [ ^ left second < right second ].
	^ left third < right third
]
