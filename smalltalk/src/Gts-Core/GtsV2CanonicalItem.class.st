"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalItem,
	#superclass : #Object,
	#instVars : [ 'kind', 'size', 'frameType', 'content', 'identifier', 'decoded', 'members', 'counted' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2CanonicalItem class >> kind: aKind size: aSize [
	"One item of a segment and its whole-read observations (P7 4.6): kind is #header, #frame, #offsets, #locator, #resync, #opaque or #damagedRegion."
	^ self new setKind: aKind size: aSize
]

{ #category : #initialization }
GtsV2CanonicalItem >> setKind: aKind size: aSize [
	kind := aKind.
	size := aSize.
	counted := false
]

{ #category : #accessing }
GtsV2CanonicalItem >> kind [ ^ kind ]

{ #category : #accessing }
GtsV2CanonicalItem >> size [ ^ size ]

{ #category : #accessing }
GtsV2CanonicalItem >> frameType [
	"The registered type of a frame the envelope of which was read, or nil."
	^ frameType
]

{ #category : #accessing }
GtsV2CanonicalItem >> frameType: aType [ frameType := aType ]

{ #category : #accessing }
GtsV2CanonicalItem >> content [
	"The content record of the envelope as stored, or nil when the envelope was not read."
	^ content
]

{ #category : #accessing }
GtsV2CanonicalItem >> content: bytes [ content := bytes ]

{ #category : #accessing }
GtsV2CanonicalItem >> identifier [ ^ identifier ]

{ #category : #accessing }
GtsV2CanonicalItem >> identifier: bytes [ identifier := bytes ]

{ #category : #accessing }
GtsV2CanonicalItem >> decoded [
	"The verified decoded payload, or nil."
	^ decoded
]

{ #category : #accessing }
GtsV2CanonicalItem >> decoded: bytes [ decoded := bytes ]

{ #category : #accessing }
GtsV2CanonicalItem >> members [
	"The member kinds of a folded pack, or nil."
	^ members
]

{ #category : #accessing }
GtsV2CanonicalItem >> members: kinds [ members := kinds ]

{ #category : #accessing }
GtsV2CanonicalItem >> isCounted [
	"Whether the item is an ordinary frame that is opaque or has a finding the canonical check counts (P7 4.6)."
	^ counted
]

{ #category : #accessing }
GtsV2CanonicalItem >> counted: aBoolean [ counted := aBoolean ]
