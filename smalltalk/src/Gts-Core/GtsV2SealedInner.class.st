"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedInner,
	#superclass : #Object,
	#instVars : [ 'innerType', 'content', 'decodedLength', 'digest', 'payload', 'deep' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2SealedInner class >> record: record payload: decoded [
	^ self new setRecord: record payload: decoded
]

{ #category : #initialization }
GtsV2SealedInner >> setRecord: record payload: decoded [
	innerType := record type.
	content := record content.
	decodedLength := record decodedLength.
	digest := record digest.
	payload := decoded
]

{ #category : #testing }
GtsV2SealedInner >> isDeep [
	"Whether the decoded payload, a CBOR root, holds an item deeper than the nesting bound of the reader."
	^ deep = true
]

{ #category : #initialization }
GtsV2SealedInner >> deep: aBoolean [
	deep := aBoolean
]

{ #category : #accessing }
GtsV2SealedInner >> innerType [
	"The sealed_inner_type code (P8 3.2)."
	^ innerType
]

{ #category : #accessing }
GtsV2SealedInner >> frameType [
	"The frame type of the inner frame, nil for sealed_members, which is no frame type."
	^ innerType <= 11 ifTrue: [ GtsV2SealedInnerRecord frameTypeOf: innerType ]
]

{ #category : #accessing }
GtsV2SealedInner >> content [
	"The deterministic encoding of the inner content record."
	^ content
]

{ #category : #accessing }
GtsV2SealedInner >> decodedLength [
	^ decodedLength
]

{ #category : #accessing }
GtsV2SealedInner >> digest [
	^ digest
]

{ #category : #accessing }
GtsV2SealedInner >> payload [
	"The decoded payload of the inner frame."
	^ payload
]
