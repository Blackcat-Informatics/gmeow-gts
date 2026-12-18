"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateDisk,
	#superclass : #GtsV2StateStorage,
	#instVars : [ 'data', 'failAt', 'flushes', 'exclusive', 'written', 'fence' ],
	#category : #'Gts-Tests'
}

{ #category : #'instance creation' }
GtsV2StateDisk class >> on: bytes [
	"A working file in memory whose writes are unfenced and whose barriers succeed."
	^ self new setData: bytes copy
]

{ #category : #initialization }
GtsV2StateDisk >> setData: bytes [
	data := bytes.
	flushes := 0.
	exclusive := false.
	written := 0
]

{ #category : #accessing }
GtsV2StateDisk >> data [
	^ data
]

{ #category : #accessing }
GtsV2StateDisk >> written [
	"The bytes written so far."
	^ written
]

{ #category : #accessing }
GtsV2StateDisk >> failBarrier: count [
	"Fail the barrier that is the count-th since now."
	failAt := flushes + count
]

{ #category : #accessing }
GtsV2StateDisk >> denyBelow: offset [
	"Fence every write that starts below the offset."
	fence := offset
]

{ #category : #locking }
GtsV2StateDisk >> locked: isExclusive do: aBlock [
	exclusive := isExclusive.
	^ [ aBlock value: self ] ensure: [ exclusive := false ]
]

{ #category : #reading }
GtsV2StateDisk >> snapshot: expectedSize [
	data size < expectedSize ifTrue: [ ^ GtsV2StateIncomplete reason: 'missing working file extent' ].
	data size = expectedSize ifFalse: [ ^ GtsV2StateOpaque reason: 'working extent changed or certified' ].
	^ data copy
]

{ #category : #writing }
GtsV2StateDisk >> permittedAt: offset size: size [
	^ exclusive and: [ fence isNil or: [ offset >= fence ] ]
]

{ #category : #writing }
GtsV2StateDisk >> write: bytes at: offset [
	(self permittedAt: offset size: bytes size) ifFalse: [ ^ GtsV2StateOpaque reason: 'unauthorized working extent' ].
	data replaceFrom: offset + 1 to: offset + bytes size with: bytes startingAt: 1.
	written := written + bytes size
]

{ #category : #writing }
GtsV2StateDisk >> flush [
	flushes := flushes + 1.
	flushes = failAt ifTrue: [ ^ GtsV2StateIo reason: 'barrier' ]
]
