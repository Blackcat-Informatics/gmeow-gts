"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateTrust,
	#superclass : #Object,
	#instVars : [ 'key', 'trusted' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateTrust class >> key: heldKey trusted: identifiers [
	"The publisher's P6 key, a GtsV2StateHeldKey, and the 32-byte key identifiers trusted for the releases that the caller admits."
	identifiers do: [ :identifier | GtsV2StateRecord octets: identifier ].
	^ self new setKey: heldKey trusted: identifiers asArray
]

{ #category : #initialization }
GtsV2StateTrust >> setKey: heldKey trusted: identifiers [
	key := heldKey.
	trusted := identifiers
]

{ #category : #accessing }
GtsV2StateTrust >> key [
	^ key
]

{ #category : #accessing }
GtsV2StateTrust >> trusted [
	"The trusted key identifiers."
	^ trusted
]
