"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateLockedDescriptor,
	#superclass : #GtsV2StateLockedFile,
	#instVars : [ 'descriptor', 'exclusive', 'allowed', 'extent' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateLockedDescriptor class >> descriptor: descriptor exclusive: exclusive allowed: allowed extent: extent [
	"The locked file description of a GtsV2StateFile; extent is its size when it was locked."
	^ self new setDescriptor: descriptor exclusive: exclusive allowed: allowed extent: extent
]

{ #category : #initialization }
GtsV2StateLockedDescriptor >> setDescriptor: aDescriptor exclusive: isExclusive allowed: aBlock extent: size [
	descriptor := aDescriptor.
	exclusive := isExclusive.
	allowed := aBlock.
	extent := size
]

{ #category : #private }
GtsV2StateLockedDescriptor >> currentExtent [
	^ GtsV2StateLibc uniqueInstance seek: descriptor offset: 0 whence: 2
]

{ #category : #reading }
GtsV2StateLockedDescriptor >> snapshot: expectedSize [
	| raw count |
	extent < expectedSize ifTrue: [ ^ GtsV2StateIncomplete reason: 'missing working file extent' ].
	extent = expectedSize ifFalse: [ ^ GtsV2StateOpaque reason: 'working extent changed or certified' ].
	raw := ByteArray new: expectedSize.
	count := GtsV2StateLibc uniqueInstance read: descriptor into: raw count: expectedSize at: 0.
	count = expectedSize ifFalse: [ ^ GtsV2StateIo reason: 'short working file read' ].
	^ raw
]

{ #category : #writing }
GtsV2StateLockedDescriptor >> permittedAt: offset size: size [
	^ exclusive and: [ (allowed value: descriptor value: offset value: size) == true ]
]

{ #category : #writing }
GtsV2StateLockedDescriptor >> write: bytes at: offset [
	| count |
	(exclusive and: [ offset >= 0 and: [ offset + bytes size <= extent
		and: [ self currentExtent = extent
		and: [ (allowed value: descriptor value: offset value: bytes size) == true ] ] ] ])
		ifFalse: [ ^ GtsV2StateOpaque reason: 'unauthorized or certified working extent' ].
	count := GtsV2StateLibc uniqueInstance write: descriptor from: bytes count: bytes size at: offset.
	count = bytes size ifFalse: [ ^ GtsV2StateIo reason: 'short working file write' ]
]

{ #category : #writing }
GtsV2StateLockedDescriptor >> flush [
	(GtsV2StateLibc uniqueInstance sync: descriptor) = 0
		ifFalse: [ ^ GtsV2StateIo reason: 'durability barrier failed' ]
]
