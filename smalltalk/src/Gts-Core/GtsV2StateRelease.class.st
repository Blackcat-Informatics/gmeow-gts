"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateRelease,
	#superclass : #Object,
	#instVars : [ 'prefix', 'tailIndexesOnly', 'assets', 'completeness' ],
	#category : #'Gts-Core'
}

{ #category : #admission }
GtsV2StateRelease class >> admit: raw admission: admission trust: trust view: view capacity: capacity work: work [
	"Read the immutable prefix of raw and resolve every required asset of the admission by its IRI. The read declares registry version 3. It requires a valid, trusted, authenticated signature on the last commit, a complete sealed view and no finding. capacity is a GtsV2ReadCapacity, trust a GtsV2StateTrust, view a GtsV2StateView and work a GtsV2StateWork. An asset that the view hides, omits or denies is reported by its cause in the completeness, in the order #opaque, #unavailable, #incomplete. Answers a GtsV2StateRelease. Signals GtsV2StateInvalid when the release or a required asset is not as the admission states and GtsV2StateCapacity when a charge or the read capacity refuses."
	| prefix read report segment frames commit folded tailOnly lastCommit offsets signatures fold |
	GtsV2StateRecord require: raw size >= admission immutableLength.
	prefix := raw copyFrom: 1 to: admission immutableLength.
	work debit: #inputBytes count: prefix size.
	read := self read: prefix capacity: capacity
		trusted: trust trusted held: { trust key entry } segmentKeys: { admission segmentKey }.
	report := read first wireReport.
	segment := self checkedSegment: read last length: prefix size.
	frames := segment at: 17.
	lastCommit := report lastValidCommitAt: 0.
	folded := OrderedCollection new.
	tailOnly := true.
	frames do: [ :frame | | type sealed |
		GtsV2StateRecord require: frame fourth size = 2.
		type := frame fourth second.
		GtsV2StateRecord require: (frame fifth = 1 and: [ frame sixth = #(1) ]).
		(lastCommit notNil and: [ frame first > lastCommit first and: [ (#(15 21) includes: type) not ] ])
			ifTrue: [ tailOnly := false ].
		sealed := report sealedFrameAt: 0 position: frame first.
		type = 17 ifTrue: [
			(sealed notNil and: [ sealed isApplied and: [ sealed opaqueReason isNil ] ])
				ifFalse: [ ^ GtsV2StateInvalid reason: 'incomplete sealed view' ] ].
		type = 18 ifTrue: [
			(sealed notNil and: [ sealed isFolded ]) ifFalse: [ ^ GtsV2StateInvalid reason: 'incomplete sealed view' ].
			sealed inner frameType ifNotNil: [ :innerType |
				(#(1 6 13) includes: innerType) ifFalse: [ ^ GtsV2StateInvalid reason: 'unsupported release content' ].
				folded add: { frame second. innerType. self fieldOf: sealed inner content. sealed inner payload } ] ].
		(#(14 15 17 18 21) includes: type) ifFalse: [ ^ GtsV2StateInvalid reason: 'unsupported release content' ] ].
	lastCommit ifNil: [ ^ GtsV2StateInvalid reason: 'missing commit' ].
	commit := frames detect: [ :frame | frame first = lastCommit first ] ifNone: [ ^ GtsV2StateInvalid reason: 'missing commit' ].
	GtsV2StateRecord require: lastCommit last = admission release.
	offsets := report segmentFact: #authenticatedOffsets at: 0.
	GtsV2StateRecord require: ((report authenticationAt: 0) first = 1 and: [ offsets includes: commit second ]).
	signatures := report signaturesAt: commit second.
	GtsV2StateRecord require: (signatures anySatisfy: [ :signature |
		signature first = 1 and: [ (trust trusted includes: (signature at: 4)) and: [ signature last = true ] ] ]).
	fold := GtsV2StateReleaseFold frames: folded asArray commit: commit second.
	^ self new setPrefix: prefix tailIndexesOnly: tailOnly
		resolving: admission view: view work: work fold: fold
]

{ #category : #admission }
GtsV2StateRelease class >> admitLayout: prefix release: release definition: definition capacity: capacity maxElements: maxElements key: key revision: revision predecessor: predecessor [
	"Admit an independently pinned, single-segment release that carries clear frames, without signatures, and answer its GtsV2StateLayout. Epoch zero needs no predecessor; a later epoch requires the independently admitted pins of the immediately preceding definition and frozen manifest. Only the blobs that a name binds to exactly one digest are assets. Signals GtsV2StateContinuation when the definition does not continue the predecessor, GtsV2StateMigration when its migration record does not bind it, GtsV2StateOpaque when the definition is private and key does not name its key, GtsV2StateCapacity when a limit refuses and GtsV2StateInvalid for any other contradiction."
	| read segment frames lastCommit commit clear fold bound assets |
	GtsV2StateRecord require: ((prefix isKindOf: ByteArray) and: [ prefix notEmpty ]).
	read := self read: prefix capacity: capacity trusted: #() held: #() segmentKeys: #().
	segment := self checkedSegment: read last length: prefix size.
	frames := segment at: 17.
	lastCommit := read first wireReport lastValidCommitAt: 0.
	lastCommit ifNil: [ ^ GtsV2StateInvalid reason: 'missing commit' ].
	GtsV2StateRecord require: lastCommit last = (GtsV2StateRecord octets: release).
	commit := frames detect: [ :frame | frame first = lastCommit first ] ifNone: [ ^ GtsV2StateInvalid reason: 'missing commit' ].
	frames do: [ :frame |
		GtsV2StateRecord require: (frame fourth size = 2 and: [ frame fifth = 1 and: [ frame sixth = #(1) ] ]).
		(frame first > lastCommit first and: [ (#(15 21) includes: frame fourth second) not ])
			ifTrue: [ ^ GtsV2StateInvalid reason: 'release has content after its commit' ] ].
	clear := self clearFramesOf: prefix capacity: capacity.
	fold := GtsV2StateReleaseFold frames: clear commit: commit second.
	bound := (fold names values select: [ :digests | digests size = 1 ]) collect: [ :digests | digests anyOne ].
	assets := Dictionary new.
	fold members keysAndValuesDo: [ :digest :body |
		(bound includes: digest) ifTrue: [ assets at: (GtsV2StatePin digest: digest length: body size) put: body ] ].
	^ GtsV2StateLayout
		admitPrefix: prefix release: release definition: definition assets: assets
		maxElements: maxElements key: key revision: revision predecessor: predecessor
		debit: [ :resource :count | GtsV2StateRecord require: count <= maxElements ]
]

{ #category : #private }
GtsV2StateRelease class >> read: prefix capacity: capacity trusted: trusted held: held segmentKeys: segmentKeys [
	"{ the GtsV2ContentRead. its file_result record } of a release prefix at registry version 3. Signals GtsV2StateCapacity when the read capacity ends the read and GtsV2StateInvalid when its input or content is refused."
	| read result |
	read := GtsV2ContentRead on: prefix.
	read capacity: capacity.
	read readers: 1 registryVersion: 3.
	read trusted: trusted held: held.
	read sealingSegmentKeys: segmentKeys recipientKeys: #().
	result := [ [ read result ]
		on: GtsV2BudgetExhausted, GtsV2ReadCancelled
		do: [ :stop | ^ (GtsV2StateCapacity resource: 'release capacity' requested: 0) signal ] ]
		on: GtsV2EnvelopeError, GtsV2SealedInputRefused
		do: [ :refusal | ^ GtsV2StateInvalid reason: 'release read' ].
	^ { read. result seventh }
]

{ #category : #private }
GtsV2StateRelease class >> checkedSegment: result length: length [
	"The record of the one segment of the file_result record of a clean read of exactly length bytes; signals GtsV2StateInvalid for any finding, a second segment or an incomplete sealed view."
	| segment |
	GtsV2StateRecord require: (result first = 2 and: [ result second size = 1 ]).
	GtsV2StateRecord require: result third isEmpty.
	segment := result second first.
	GtsV2StateRecord require: ((segment at: 2) = 0 and: [ (segment at: 3) = length ]).
	GtsV2StateRecord require: (segment at: 18) isEmpty.
	GtsV2StateRecord require: ((segment at: 17) allSatisfy: [ :frame | frame last isEmpty ]).
	result fifth first = 1 ifFalse: [ ^ GtsV2StateInvalid reason: 'incomplete sealed view' ].
	^ segment
]

{ #category : #private }
GtsV2StateRelease class >> fieldOf: contentBytes [
	^ GtsV2Field walker: (GtsV2CborWalker on: contentBytes) from: 1 to: contentBytes size + 1
]

{ #category : #private }
GtsV2StateRelease class >> clearFramesOf: prefix capacity: capacity [
	"The terms, bindings, blob and pack frames of a clear release as { offset. type. content. payload }; any other frame before the commit is unsupported content."
	| wire frames |
	wire := GtsV2Wire inspect: prefix budget: (capacity payloadBudget registryVersion: 3; yourself).
	frames := OrderedCollection new.
	wire eventsDo: [ :event |
		(event kind = #frame and: [ event frameType notNil ]) ifTrue: [
			(#(1 6 9 13) includes: event frameType)
				ifTrue: [ frames add: { event offset. event frameType. event frame content. event payload decoded } ]
				ifFalse: [
					(#(14 15 21) includes: event frameType)
						ifFalse: [ ^ GtsV2StateInvalid reason: 'unsupported release content' ] ] ] ]
		retainDecoded: true.
	^ frames asArray
]

{ #category : #initialization }
GtsV2StateRelease >> setPrefix: bytes tailIndexesOnly: aBoolean resolving: admission view: view work: work fold: fold [
	| blocked |
	prefix := bytes.
	tailIndexesOnly := aBoolean.
	assets := Dictionary new.
	blocked := Set new.
	admission assets do: [ :each | | pin bound body |
		pin := each value.
		work debit: #references count: 1.
		bound := fold names at: admission namespace, each key ifAbsent: [ Set new ].
		(view hidden includes: pin digest)
			ifTrue: [ blocked add: #opaque ]
			ifFalse: [
				(view denied includes: pin digest)
					ifTrue: [ blocked add: #unavailable ]
					ifFalse: [
						((view omitted includes: pin digest) or: [ bound isEmpty ])
							ifTrue: [ blocked add: #incomplete ]
							ifFalse: [
								(bound = (Set with: pin digest) and: [ fold members includesKey: pin digest ])
									ifFalse: [ ^ GtsV2StateInvalid reason: 'asset' ].
								body := fold members at: pin digest.
								work debit: #decodedBytes count: body size.
								work meter debit: { #hashed -> body size. #crypto -> 1 }.
								GtsV2StateRecord require: (GtsV2StatePin of: body) = pin.
								assets at: pin put: body ] ] ] ].
	completeness := #(#opaque #unavailable #incomplete) detect: [ :cause | blocked includes: cause ] ifNone: [ #verified ]
]

{ #category : #accessing }
GtsV2StateRelease >> prefix [
	"The immutable prefix that was read."
	^ prefix
]

{ #category : #accessing }
GtsV2StateRelease >> tailIndexesOnly [
	"Whether only index frames follow the last commit, which a layout needs of its release."
	^ tailIndexesOnly
]

{ #category : #accessing }
GtsV2StateRelease >> assets [
	"A Dictionary from the GtsV2StatePin of each resolved asset to its body."
	^ assets
]

{ #category : #accessing }
GtsV2StateRelease >> completeness [
	"#verified, or the first cause of an unavailable asset: #opaque, #unavailable or #incomplete."
	^ completeness
]

{ #category : #layout }
GtsV2StateRelease >> layoutOf: admission definition: definition key: key revision: revision predecessor: predecessor maxElements: maxElements debit: debit [
	"The GtsV2StateLayout of the release, whose assets the admission resolved. Signals GtsV2StateInvalid when index frames do not alone follow the commit and the errors of GtsV2StateLayout class>>admitPrefix:release:definition:assets:maxElements:key:revision:predecessor:debit: otherwise."
	GtsV2StateRecord require: tailIndexesOnly.
	^ GtsV2StateLayout
		admitPrefix: prefix release: admission release definition: definition assets: assets
		maxElements: maxElements key: key revision: revision predecessor: predecessor debit: debit
]
