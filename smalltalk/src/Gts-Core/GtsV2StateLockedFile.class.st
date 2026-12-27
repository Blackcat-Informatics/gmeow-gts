"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateLockedFile,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #reading }
GtsV2StateLockedFile >> snapshot: expectedSize [
	"The whole working file, a ByteArray of exactly expectedSize bytes. Signals GtsV2StateIncomplete when the extent is shorter, GtsV2StateOpaque when it changed or is certified and GtsV2StateIo on a failed read."
	^ self subclassResponsibility
]

{ #category : #writing }
GtsV2StateLockedFile >> permittedAt: offset size: size [
	"Whether the write fence of the host permits a write of size bytes at the 0-based offset."
	^ self subclassResponsibility
]

{ #category : #writing }
GtsV2StateLockedFile >> write: bytes at: offset [
	"Write bytes at the 0-based offset. Signals GtsV2StateOpaque when the write is not authorized and GtsV2StateIo on a failed write."
	^ self subclassResponsibility
]

{ #category : #writing }
GtsV2StateLockedFile >> flush [
	"A durability barrier. Signals GtsV2StateIo when the barrier fails."
	^ self subclassResponsibility
]
