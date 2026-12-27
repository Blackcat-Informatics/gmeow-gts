"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StatePin,
	#superclass : #Object,
	#instVars : [ 'digest', 'length' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StatePin class >> digest: octets length: length [
	"The name and size of an immutable P4 body: its 32-byte unit digest and its length. Signals GtsV2StateInvalid for any other digest or size."
	^ self new setDigest: (GtsV2StateRecord octets: octets) length: (GtsV2StateRecord number: length)
]

{ #category : #'instance creation' }
GtsV2StatePin class >> of: body [
	^ self digest: (GtsBlake3 deriveWith: 'gts2 unit' bytes: body) length: body size
]

{ #category : #'instance creation' }
GtsV2StatePin class >> parse: value [
	"Read a pin from its record { { 1. digest }. length }. A name of an algorithm other than 1 is refused."
	| pair name |
	pair := GtsV2StateRecord fields: value size: 2.
	name := GtsV2StateRecord fields: pair first size: 2.
	GtsV2StateRecord require: (GtsV2StateRecord number: name first) = 1.
	^ self digest: name second length: pair second
]

{ #category : #initialization }
GtsV2StatePin >> setDigest: octets length: count [
	digest := octets.
	length := count
]

{ #category : #accessing }
GtsV2StatePin >> digest [
	^ digest
]

{ #category : #accessing }
GtsV2StatePin >> length [
	^ length
]

{ #category : #accessing }
GtsV2StatePin >> record [
	"The record { { 1. digest }. length } of the pin."
	^ { { 1. digest }. length }
]

{ #category : #comparing }
GtsV2StatePin >> = other [
	^ (other isKindOf: GtsV2StatePin) and: [ digest = other digest and: [ length = other length ] ]
]

{ #category : #comparing }
GtsV2StatePin >> hash [
	^ digest hash bitXor: length hash
]
