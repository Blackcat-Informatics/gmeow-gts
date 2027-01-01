"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedFrame,
	#superclass : #Object,
	#instVars : [ 'position', 'offset', 'length', 'frameType', 'applied', 'opaqueReason', 'payloadState', 'findings', 'inner', 'ordinal', 'packUnits', 'memberIndex', 'externalFindings', 'rebuilds', 'unsupported', 'envelopeFault', 'innerSteps' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2SealedFrame class >> position: position offset: offset length: length frameType: frameType ordinal: ordinal [
	^ self new setPosition: position offset: offset length: length frameType: frameType ordinal: ordinal
]

{ #category : #initialization }
GtsV2SealedFrame >> setPosition: aPosition offset: anOffset length: aLength frameType: aType ordinal: anOrdinal [
	position := aPosition.
	offset := anOffset.
	length := aLength.
	frameType := aType.
	ordinal := anOrdinal.
	applied := false.
	unsupported := false.
	envelopeFault := false.
	innerSteps := IdentityDictionary new.
	externalFindings := OrderedCollection new.
	rebuilds := #().
	findings := OrderedCollection new
]

{ #category : #accessing }
GtsV2SealedFrame >> position [
	^ position
]

{ #category : #accessing }
GtsV2SealedFrame >> offset [
	^ offset
]

{ #category : #accessing }
GtsV2SealedFrame >> length [
	^ length
]

{ #category : #accessing }
GtsV2SealedFrame >> frameType [
	^ frameType
]

{ #category : #accessing }
GtsV2SealedFrame >> ordinal [
	^ ordinal
]

{ #category : #accessing }
GtsV2SealedFrame >> findings [
	^ findings
]

{ #category : #accessing }
GtsV2SealedFrame >> inner [
	"The inner frame of a sealed frame that opened (P8 6.7), or nil."
	^ inner
]

{ #category : #accessing }
GtsV2SealedFrame >> inner: anInnerFrame [
	inner := anInnerFrame
]

{ #category : #accessing }
GtsV2SealedFrame >> isApplied [
	"A keys frame whose entry the key table holds."
	^ applied
]

{ #category : #accessing }
GtsV2SealedFrame >> markApplied [
	applied := true
]

{ #category : #accessing }
GtsV2SealedFrame >> opaqueReason [
	"The opaque_reason code this layer gives the frame (1 damaged, 2 malformed, 4 unsupported_critical, 5 stopped, 6 chain_break, 7 exceeds_capacity, 8 unknown_codec, 9 missing_key), or nil."
	^ opaqueReason
]

{ #category : #accessing }
GtsV2SealedFrame >> opaqueReason: code [
	opaqueReason := code
]

{ #category : #accessing }
GtsV2SealedFrame >> payloadState [
	"nil when the container's payload state stands; otherwise #damaged or { #unchecked. reason code }."
	^ payloadState
]

{ #category : #accessing }
GtsV2SealedFrame >> payloadState: state [
	payloadState := state
]

{ #category : #testing }
GtsV2SealedFrame >> isResolved [
	"Opened to an inner frame at step 9, whatever the rules of step 10 then decide (P8-62)."
	^ inner notNil
]

{ #category : #testing }
GtsV2SealedFrame >> isFolded [
	"Opened and not made opaque by a rule of step 10; a sealed frame that is not folded is counted in unopened_sealed (P8 7.2)."
	^ inner notNil and: [ opaqueReason isNil ]
]

{ #category : #accessing }
GtsV2SealedFrame >> packUnits [
	"For a pack whose members are counted (P8-62), a Dictionary from the member index to the unit digest of each chunk and blob member; nil otherwise."
	^ packUnits
]

{ #category : #accessing }
GtsV2SealedFrame >> packUnits: units [
	packUnits := units
]

{ #category : #accessing }
GtsV2SealedFrame >> memberIndex [
	"The GtsV2SealedMemberIndex of a sealed member index that passes P8-43, or nil."
	^ memberIndex
]

{ #category : #accessing }
GtsV2SealedFrame >> memberIndex: anIndex [
	memberIndex := anIndex
]

{ #category : #reporting }
GtsV2SealedFrame >> addClaimFailed [
	"index_claim_failed with the reason sealed_members at the position of this frame (P8-44, P8-45)."
	findings add: (GtsV2SealedFinding code: 18 reason: (GtsV2SealedFinding reasonCodeOf: 'sealed_members') position: position offset: nil length: nil count: nil)
]

{ #category : #reporting }
GtsV2SealedFrame >> add: code reason: reason [
	findings add: (GtsV2SealedFinding code: code reason: reason position: position offset: offset length: length count: nil)
]

{ #category : #reporting }
GtsV2SealedFrame >> add: code reason: reason count: count [
	findings add: (GtsV2SealedFinding code: code reason: reason position: position offset: offset length: length count: count)
]

{ #category : #reporting }
GtsV2SealedFrame >> addUnknownCodec: codec [
	findings add: (GtsV2SealedFinding unknownCodec: codec position: position)
]

{ #category : #reporting }
GtsV2SealedFrame >> addAtPosition: code count: count [
	"The findings of P8 3.4 that name only a position (and a count)."
	findings add: (GtsV2SealedFinding code: code reason: nil position: position offset: nil length: nil count: count)
]

{ #category : #reporting }
GtsV2SealedFrame >> malformed: reasonName [
	self add: 7 reason: (GtsV2SealedFinding reasonCodeOf: reasonName).
	opaqueReason := 2
]

{ #category : #testing }
GtsV2SealedFrame >> hasEnvelopeFault [
	^ envelopeFault
]

{ #category : #reporting }
GtsV2SealedFrame >> refuseDepth [
	"The inner record or the decoded inner payload holds an item deeper than the bound, which counts no failed opening (P8 7.2, DEPTH). The inner frame of a payload that steps 8 and 9 accepted stands unfolded (P8 6.7), so a terms frame reserves its ids (P3 2.1)."
	self add: 20 reason: (GtsV2SealedFinding reasonCodeOf: 'nesting_depth') count: GtsV2CborWalker nestingLimit + 1.
	payloadState := { #unchecked. 2 }.
	opaqueReason := 7
]

{ #category : #reporting }
GtsV2SealedFrame >> typedFindings [
	"The findings of the frame as the records of P7 1.1, in the order of P7: the findings of the opening, sorted by the bytes of their encoding; then the findings that step 10 gives as for a clear frame of the inner type, in the order of that judgement; then the index claims (code 18)."
	| opening claims |
	opening := (findings reject: [ :finding | finding code = 18 ]) collect: [ :finding | finding asTyped ].
	claims := (findings select: [ :finding | finding code = 18 ]) collect: [ :finding | finding asTyped ].
	^ (self sortedTyped: opening), externalFindings asArray, (self sortedTyped: claims)
]

{ #category : #reporting }
GtsV2SealedFrame >> addInnerFinding: record step: step [
	"A finding of the rules of step 10 (P8 7.2), as a P7 record, with the number of the step of the reading that produces it."
	externalFindings add: record.
	innerSteps at: record put: step
]

{ #category : #reporting }
GtsV2SealedFrame >> envelopeMalformed: reasonName [
	"A violation of a field rule of the envelope, which the step ITEMS judges (P7 3.6, CONTENT)."
	envelopeFault := true.
	self malformed: reasonName
]

{ #category : #reporting }
GtsV2SealedFrame >> stepOf: record [
	"The number of the step of the reading that produces one of the typedFindings (P7 3.6): CONTENT for all that P8 defines, but for the envelope, the claims of the member indexes and the findings of a folded inner frame."
	innerSteps at: record ifPresent: [ :step | ^ step ].
	record first = 18 ifTrue: [ ^ 19 ].
	^ (envelopeFault and: [ record first = 7 ]) ifTrue: [ 4 ] ifFalse: [ 11 ]
]

{ #category : #accessing }
GtsV2SealedFrame >> rebuilds [
	"The rebuild records of the declarations of the inner frame (P4), as P7 records."
	^ rebuilds
]

{ #category : #accessing }
GtsV2SealedFrame >> rebuilds: records [
	rebuilds := records
]

{ #category : #accessing }
GtsV2SealedFrame >> isUnsupported [
	"The inner frame holds a value this reader does not know and is critical (P8-33); the rules of step 10 decide its outcome."
	^ unsupported
]

{ #category : #accessing }
GtsV2SealedFrame >> markUnsupported [
	unsupported := true
]

{ #category : #private }
GtsV2SealedFrame >> sortedTyped: records [
	^ records asArray sort: [ :a :b | self encoding: (GtsCborWriter encode: a) isLessThan: (GtsCborWriter encode: b) ]
]

{ #category : #private }
GtsV2SealedFrame >> encoding: left isLessThan: right [
	^ GtsCborWriter encodedByteKey: left isLessThan: right
]
