"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedMemberJudge,
	#superclass : #Object,
	#instVars : [ 'views', 'keys', 'unattributed', 'broken', 'claims' ],
	#category : #'Gts-Core'
}

{ #category : #judging }
GtsV2SealedMemberJudge class >> judge: views [
	"The layout (P8-62), claims (P8-44) and runs (P8-45) of the sealed member indexes of one segment, from the GtsV2SealedView of each of its frames in segment order. Answers the judge: broken maps the position of each member index whose layout fails to true, and claims lists the position of each index_claim_failed with the reason sealed_members, in the order they are found."
	^ self new judge: views
]

{ #category : #constants }
GtsV2SealedMemberJudge class >> runMembers [
	"Nr, the count constant of the entry frames (P7, The constants)."
	^ 1 bitShift: 20
]

{ #category : #accessing }
GtsV2SealedMemberJudge >> broken [
	^ broken
]

{ #category : #accessing }
GtsV2SealedMemberJudge >> claims [
	^ claims
]

{ #category : #judging }
GtsV2SealedMemberJudge >> judge: segmentViews [
	| neighbour |
	views := segmentViews.
	keys := Dictionary new.
	broken := Dictionary new.
	claims := OrderedCollection new.
	unattributed := nil.
	neighbour := nil.
	views do: [ :view |
		view isTransparent ifFalse: [
			(view isSealed and: [ view ordinal notNil ])
				ifTrue: [ self observe: view after: neighbour ].
			neighbour := view ] ].
	keys keysAndValuesDo: [ :keyIndex :state |
		(state at: #hasUnresolved) ifFalse: [
			self judgeRunsOf: keyIndex state: state.
			self judgeClaimsOf: state ] ]
]

{ #category : #private }
GtsV2SealedMemberJudge >> newState [
	^ Dictionary new
		at: #admitted put: 0;
		at: #unresolved put: nil;
		at: #uncountedAfter put: false;
		at: #packs put: OrderedCollection new;
		at: #indexes put: OrderedCollection new;
		at: #hasUnresolved put: false;
		yourself
]

{ #category : #private }
GtsV2SealedMemberJudge >> observe: view after: neighbour [
	| state |
	view keyIndex ifNil: [ unattributed := view ordinal. ^ self ].
	state := keys at: view keyIndex ifAbsentPut: [ self newState ].
	view isResolved ifFalse: [
		state at: #unresolved put: view ordinal.
		state at: #hasUnresolved put: true.
		^ self ].
	view isPack ifTrue: [
		(state at: #packs) add: view.
		(view packUnits isNil and: [ view ordinal > (state at: #admitted) ])
			ifTrue: [ state at: #uncountedAfter put: true ].
		^ self ].
	view memberIndex ifNotNil: [ self judgeLayoutOf: view after: neighbour state: state ]
]

{ #category : #private }
GtsV2SealedMemberJudge >> judgeLayoutOf: view after: neighbour state: state [
	"P8-62 for one member index; an admitted index updates the state of its key."
	| member first admitted candidate threshold counted n s neighbourOk breaks limit |
	member := view memberIndex.
	first := member first.
	admitted := state at: #admitted.
	limit := self class runMembers.
	"The candidate is the later of the last unresolved frame of the key and the last unattributed frame, one above the last admitted index; there is none only when neither is present."
	candidate := state at: #unresolved.
	(unattributed notNil and: [ unattributed > admitted ])
		ifTrue: [ candidate := candidate ifNil: [ unattributed ] ifNotNil: [ :ordinal | ordinal max: unattributed ] ].
	threshold := candidate ifNil: [ admitted ].
	counted := (state at: #packs) select: [ :pack |
		pack packUnits notNil and: [ pack ordinal > threshold ] ].
	n := counted size min: 2.
	s := (counted inject: 0 into: [ :sum :pack | sum + pack packUnits size ]) min: limit + 1.
	"A frame with no effective identifier has no ordinal and is as a neighbour none of the three kinds."
	neighbourOk := neighbour notNil and: [ neighbour isSealed and: [ neighbour ordinal notNil and: [
		neighbour keyIndex isNil or: [
			neighbour keyIndex = member keyIndex and: [ neighbour isPack or: [ neighbour isResolved not ] ] ] ] ] ].
	breaks := (first > 0 and: [ neighbour notNil and: [ neighbour ordinal = first ] ])
		or: [ (candidate isNil and: [ first ~= admitted ])
		or: [ (candidate notNil and: [ first < admitted or: [ first > candidate ] ])
		or: [ neighbourOk not
		or: [ (n >= 2 and: [ s >= (limit + 1) ])
		or: [ candidate isNil and: [ (state at: #uncountedAfter) not and: [ n = 0 ] ] ] ] ] ] ].
	breaks ifTrue: [ broken at: view position put: true. ^ self ].
	state at: #admitted put: view ordinal.
	state at: #unresolved put: nil.
	state at: #uncountedAfter put: false.
	(state at: #indexes) add: member
]

{ #category : #private }
GtsV2SealedMemberJudge >> judgeRunsOf: keyIndex state: state [
	"The runs of P8-45 over the packs of a key whose members are counted; each run whose last pack has no member index of the key directly after it is one failed claim."
	| packs runs start total end weight ordered |
	packs := (state at: #packs) select: [ :pack | pack packUnits notNil ].
	runs := OrderedCollection new.
	start := 1.
	[ start <= packs size ] whileTrue: [
		total := 0.
		end := start.
		[ end <= packs size and: [
			weight := (packs at: end) packUnits size.
			(end > start and: [ total + weight > self class runMembers ]) not ] ] whileTrue: [
			total := total + weight.
			end := end + 1 ].
		runs add: (packs at: end - 1).
		start := end ].
	runs ifEmpty: [ ^ self ].
	ordered := views reject: [ :view | view isTransparent ].
	runs do: [ :last | | at after |
		at := ordered indexOf: last.
		after := at < ordered size ifTrue: [ ordered at: at + 1 ].
		(after notNil and: [ after isMemberFrame and: [ after keyIndex = keyIndex ] ])
			ifFalse: [ claims add: last position ] ]
]

{ #category : #private }
GtsV2SealedMemberJudge >> judgeClaimsOf: state [
	"P8-44: the chain of admitted member indexes against the packs they cover."
	| indexes byOrdinal current low high covered listed |
	indexes := state at: #indexes.
	indexes ifEmpty: [ ^ self ].
	byOrdinal := Dictionary new.
	indexes do: [ :index | byOrdinal at: index ordinal put: index ].
	current := indexes inject: indexes first into: [ :best :index | index ordinal > best ordinal ifTrue: [ index ] ifFalse: [ best ] ].
	[ true ] whileTrue: [
		low := current first.
		high := current ordinal - 1.
		covered := (state at: #packs) select: [ :pack |
			pack packUnits notNil and: [ pack ordinal between: low and: high ] ].
		listed := Set new.
		current entries do: [ :entry |
			listed add: { entry second. entry third }.
			(covered anySatisfy: [ :pack |
				pack ordinal = entry second and: [ (pack packUnits at: entry third ifAbsent: [ nil ]) = entry first ] ])
				ifFalse: [ claims add: current position ] ].
		covered do: [ :pack |
			pack packUnits keysDo: [ :memberIndex |
				(listed includes: { pack ordinal. memberIndex }) ifFalse: [ claims add: current position ] ] ].
		current first = 0 ifTrue: [ ^ self ].
		current := byOrdinal at: current first ifAbsent: [
			claims add: current position.
			^ self ] ]
]
