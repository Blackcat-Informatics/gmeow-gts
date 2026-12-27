"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateOverflow,
	#superclass : #GtsV2StateInvalid,
	#category : #'Gts-Core'
}

{ #category : #validation }
GtsV2StateOverflow class >> check: value [
	"Answer value, a length, product, sum or bit extent of a state record. Signals GtsV2StateOverflow outside the unsigned 64-bit range (P12 section 1). It is an invalid state to a caller whose verdict does not name overflow."
	(value between: 0 and: 18446744073709551615) ifFalse: [ ^ self reason: 'state arithmetic outside the unsigned 64-bit range' ].
	^ value
]
