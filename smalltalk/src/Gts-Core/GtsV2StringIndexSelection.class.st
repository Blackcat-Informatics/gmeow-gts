"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StringIndexSelection,
	#superclass : #Object,
	#category : #'Gts-Core'
}

{ #category : #selecting }
GtsV2StringIndexSelection class >> evidence: result report: report in: ordinal target: target literal: literal probeLimit: limit matching: sameInputs capacity: capacity [
	"The decision of P7 3.9b rules 1 to 4 for one literal; see GtsV2ContentRead >> selectStringIndexInSegment:target:literal:probeLimit:bytes:capacity:trusted:held:."
	| tuple unknown frames index signer decision reported |
	tuple := self parse: target.
	unknown := { 'unknown'. target. #(1). #(1) }.
	(result isNil or: [ sameInputs not or: [ (literal isKindOf: ByteArray) not or: [ ordinal isInteger not or: [ ordinal < 0 ] ] ] ])
		ifTrue: [ ^ unknown ].
	index := (report stringIndexesAt: ordinal) detect: [ :each |
		(each at: #binding) in: [ :binding | (binding at: #position) = tuple first and: [ (binding at: #member) = (tuple at: 2) ] ] ]
		ifNone: [ ^ unknown ].
	(((tuple at: 3) first = 1 and: [ ((index at: #binding) at: #digest) = (tuple at: 3) second ]) and: [ ((index at: #binding) at: #length) = tuple last ])
		ifFalse: [ ^ unknown ].
	frames := ((result seventh at: 2) at: ordinal + 1) at: 17.
	signer := nil.
	frames do: [ :frame |
		signer ifNil: [
			(frame at: 8) do: [ :signature |
				(signer isNil and: [ (signature at: 7) and: [ (signature at: 5) = 0 and: [ (signature at: 6) > (index at: #ordinary) ] ] ])
					ifTrue: [ signer := signature at: 4 ] ] ] ].
	reported := false.
	decision := 'unknown'.
	((index at: #status) = #verified
		and: [ literal size >= 3 and: [ literal size <= (capacity at: 'decoded_bytes_per_frame')
		and: [ limit isInteger and: [ (limit between: 0 and: 18446744073709551615) and: [
			limit >= (GtsV2UnitFilter probeCount: literal size) ] ] ] ] ])
		ifTrue: [
			reported := true.
			decision := ((index at: #filter) containsAll: (GtsV2UnitFilter unitKeys: literal))
				ifTrue: [ 'possible' ]
				ifFalse: [
					(((index at: #binding) at: #law) = 2 and: [ signer notNil ])
						ifTrue: [ 'exclude' ]
						ifFalse: [ 'unknown' ] ] ].
	^ { decision. target.
		reported ifTrue: [ { 2. index at: #identifier } ] ifFalse: [ #(1) ].
		(decision = 'exclude' and: [ signer notNil ]) ifTrue: [ { 2. signer } ] ifFalse: [ #(1) ] }
]

{ #category : #private }
GtsV2StringIndexSelection class >> parse: target [
	"The tuple { position. member or nil. { algorithm. digest }. length }, or a signal."
	| option name |
	(target isArray and: [ target size = 4 ]) ifFalse: [ GtsV2EnvelopeError signal: 'invalid string index target tuple' ].
	option := target at: 2.
	name := target at: 3.
	(self isUnsigned: target first) & (self isUnsigned: target last) & (self isOption: option) & (self isName: name)
		ifFalse: [ GtsV2EnvelopeError signal: 'invalid string index target tuple' ].
	^ { target first. option size = 2 ifTrue: [ option second ]. name. target last }
]

{ #category : #private }
GtsV2StringIndexSelection class >> isUnsigned: value [
	^ value isInteger and: [ value >= 0 ]
]

{ #category : #private }
GtsV2StringIndexSelection class >> isOption: option [
	^ option isArray and: [
		option = #(1) or: [ option size = 2 and: [ option first = 2 and: [ self isUnsigned: option second ] ] ] ]
]

{ #category : #private }
GtsV2StringIndexSelection class >> isName: name [
	^ name isArray and: [ name size = 2 and: [ name first isInteger and: [ (name second isKindOf: ByteArray) ] ] ]
]
