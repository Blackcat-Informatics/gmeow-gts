"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedFinding,
	#superclass : #Object,
	#instVars : [ 'code', 'reason', 'position', 'offset', 'length', 'count', 'subject' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2SealedFinding class >> code: code reason: reason position: position offset: offset length: length count: count [
	^ self new setCode: code reason: reason position: position offset: offset length: length count: count
]

{ #category : #'instance creation' }
GtsV2SealedFinding class >> unknownCodec: codec position: position [
	"The finding of a storage tag or a codec that the reader does not hold: the code is its subject, and it has no offset and no length (P2-46)."
	^ (self code: 5 reason: (self reasonCodeOf: 'unknown_codec') position: position offset: nil length: nil count: nil)
		subject: { 1. codec };
		yourself
]

{ #category : #constants }
GtsV2SealedFinding class >> reasonCodeOf: name [
	"The reason codes of P2 that sealing uses (P1 and P8 3.5)."
	^ (Dictionary newFromPairs: {
		'unknown_codec'. 1. 'not_deterministic'. 3. 'wrong_type'. 4. 'wrong_length'. 5. 'out_of_range'. 6.
		'unregistered_value'. 7. 'unordered_or_repeated'. 8. 'inconsistent_counts'. 9.
		'forbidden_combination'. 10. 'codec_constraint'. 11. 'payload_digest'. 12. 'decoded_length'. 13.
		'decode_failed'. 16. 'decoded_size'. 30. 'total_decoded'. 86. 'padding'. 93. 'sealed_ordinal'. 94.
		'sealed_members'. 95. 'failed_openings'. 96. 'aead'. 97. 'commitment'. 98. 'nesting_depth'. 100 }) at: name
]

{ #category : #initialization }
GtsV2SealedFinding >> setCode: aCode reason: aReason position: aPosition offset: anOffset length: aLength count: aTotal [
	code := aCode.
	reason := aReason.
	position := aPosition.
	offset := anOffset.
	length := aLength.
	count := aTotal
]

{ #category : #accessing }
GtsV2SealedFinding >> subject: aSubject [
	subject := aSubject
]

{ #category : #accessing }
GtsV2SealedFinding >> code [
	^ code
]

{ #category : #accessing }
GtsV2SealedFinding >> reason [
	^ reason
]

{ #category : #accessing }
GtsV2SealedFinding >> position [
	^ position
]

{ #category : #accessing }
GtsV2SealedFinding >> offset [
	^ offset
]

{ #category : #accessing }
GtsV2SealedFinding >> length [
	^ length
]

{ #category : #accessing }
GtsV2SealedFinding >> count [
	^ count
]

{ #category : #converting }
GtsV2SealedFinding >> option: value [
	^ value ifNil: [ #(1) ] ifNotNil: [ { 2. value } ]
]

{ #category : #converting }
GtsV2SealedFinding >> asTyped [
	"The finding record of P7 1.1: code, reason, subject, position, offset, length, count."
	^ { code. self option: reason. self option: subject. self option: position. self option: offset. self option: length. self option: count }
]

{ #category : #converting }
GtsV2SealedFinding >> encoding [
	^ GtsCborWriter encode: self asTyped
]

{ #category : #printing }
GtsV2SealedFinding >> printOn: aStream [
	aStream << 'finding ' << code printString.
	reason ifNotNil: [ aStream << '/' << reason printString ].
	aStream << ' p=' << position printString.
	count ifNotNil: [ aStream << ' c=' << count printString ]
]
