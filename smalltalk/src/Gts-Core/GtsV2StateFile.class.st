"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateFile,
	#superclass : #GtsV2StateStorage,
	#instVars : [ 'path', 'supportsPublication', 'allowed' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateFile class >> path: path supportsPublication: supportsPublication allowed: allowed [
	"A POSIX working file for a host that guarantees isolated durable writes. path is the absolute path of an existing regular file; supportsPublication is a block of the file descriptor that answers whether the filesystem supplies stable identity, isolated writes and durable fsync; allowed is a block of the descriptor, an offset and a size that answers whether the grant permits a write, and must reject every range that an exact-byte certification protects. The host owns the directory and prevents path replacement. Each lock opens a new file description."
	^ self new setPath: path supportsPublication: supportsPublication allowed: allowed
]

{ #category : #constants }
GtsV2StateFile class >> noFollow [
	"O_NOFOLLOW of the platform: 0x8000 on ARM, 0x20000 elsewhere."
	^ (Smalltalk vm architectureName includesSubstring: 'aarch64') | (Smalltalk vm architectureName includesSubstring: 'arm')
		ifTrue: [ 16r8000 ]
		ifFalse: [ 16r20000 ]
]

{ #category : #initialization }
GtsV2StateFile >> setPath: aPath supportsPublication: supports allowed: aBlock [
	path := aPath.
	supportsPublication := supports.
	allowed := aBlock
]

{ #category : #locking }
GtsV2StateFile >> locked: exclusive do: aBlock [
	| libc descriptor |
	Smalltalk os isUnix ifFalse: [ ^ GtsV2StateUnsupported new signal: 'POSIX locking required' ].
	path asFileReference isFile ifFalse: [ ^ GtsV2StateUnsupported new signal: 'regular file required' ].
	libc := GtsV2StateLibc uniqueInstance.
	"O_RDWR or O_RDONLY, O_NOFOLLOW and O_NONBLOCK."
	descriptor := libc open: path asByteArray, #[0] flags: (exclusive ifTrue: [ 2 ] ifFalse: [ 0 ]) | self class noFollow | 16r800.
	descriptor < 0 ifTrue: [ ^ GtsV2StateIo reason: 'the working file cannot be opened' ].
	^ [
		(libc lock: descriptor operation: (exclusive ifTrue: [ 2 ] ifFalse: [ 1 ])) = 0
			ifFalse: [ ^ GtsV2StateIo reason: 'the working file cannot be locked' ].
		(supportsPublication value: descriptor)
			ifFalse: [ ^ GtsV2StateUnsupported new signal: 'storage contract unavailable' ].
		aBlock value: (GtsV2StateLockedDescriptor
			descriptor: descriptor exclusive: exclusive allowed: allowed
			extent: (libc seek: descriptor offset: 0 whence: 2)) ]
		ensure: [ libc close: descriptor ]
]
