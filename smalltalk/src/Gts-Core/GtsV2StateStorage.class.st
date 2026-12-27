"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateStorage,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #locking }
GtsV2StateStorage >> locked: exclusive do: aBlock [
	"Lock the file, exclusive or shared, evaluate aBlock with a GtsV2StateLockedFile and answer its value. The lock ends when the block does, however it ends. Refuse unsupported storage before evaluating the block, by signalling GtsV2StateUnsupported; signal GtsV2StateIo when the file cannot be opened or locked. Storage must give durable barriers, stable identity, isolated slot writes and an independently enforced P11 write fence."
	^ self subclassResponsibility
]
