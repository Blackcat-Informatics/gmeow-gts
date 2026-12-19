"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ContentRead,
	#superclass : #Object,
	#instVars : [ 'canonicalFeed', 'sealingKeys', 'bytes', 'capacity', 'readers', 'registryVersion', 'profiles', 'marks', 'trusted', 'held', 'work', 'labelling', 'holdsReferenceEncoder', 'report', 'built' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2ContentRead class >> on: aByteArray [
	^ self new setBytes: aByteArray
]

{ #category : #initialization }
GtsV2ContentRead >> setBytes: aByteArray [
	bytes := aByteArray.
	capacity := GtsV2ReadCapacity default.
	readers := 1.
	registryVersion := 1.
	profiles := #().
	marks := #(1).
	trusted := #().
	held := #().
	^ self
]

{ #category : #accessing }
GtsV2ContentRead >> capacity [
	^ capacity
]

{ #category : #configuring }
GtsV2ContentRead >> capacity: aReadCapacity [
	capacity := aReadCapacity
]

{ #category : #configuring }
GtsV2ContentRead >> holdsReferenceEncoder: aBoolean [
	"Whether the reader holds the reference encoder, which the storage level of the canonical check needs (P7 4.4)."
	holdsReferenceEncoder := aBoolean
]

{ #category : #configuring }
GtsV2ContentRead >> readers: aCode registryVersion: aVersion [
	"The claim of the reader: its generations (1 second only, 2 first and second) and the registry version it implements."
	readers := aCode.
	registryVersion := aVersion
]

{ #category : #configuring }
GtsV2ContentRead >> profiles: records marks: anOption [
	"The profiles the reader implements, as { profile. checks } records: dist (1) with up to 5 checks, evidence (2) with up to 8, stream (3) with up to 2, files (5) with up to 11 and rollset (7) with up to 6. A profile that a segment declares and the reader does not implement is reported as not checked; a claim of another profile, or of more checks than this reader runs, is refused."
	records do: [ :record |
		((GtsV2ProfileChecks checksOf: record first) >= record second and: [ record second >= 1 ])
			ifFalse: [ GtsV2EnvelopeError signal: 'this reader does not implement ', record second printString, ' checks of profile ', record first printString ] ].
	profiles := records.
	marks := anOption
]

{ #category : #configuring }
GtsV2ContentRead >> trusted: keyIdentifiers held: entries [
	"Trusted key identifiers and held keys as { key identifier. algorithm. public key } of byte arrays."
	trusted := keyIdentifiers.
	held := entries
]

{ #category : #configuring }
GtsV2ContentRead >> sealingSegmentKeys: segmentEntries recipientKeys: recipientEntries [
	"The sealing input of the read as { key identifier. segment key } and { suite. recipient key identifier. seed } entries (P8 4.4)."
	sealingKeys := { segmentEntries. recipientEntries }
]

{ #category : #configuring }
GtsV2ContentRead >> work: aWorkBudget [
	work := aWorkBudget
]

{ #category : #accessing }
GtsV2ContentRead >> workBudget [
	"The budget of the read, which the labelling source debits as the wire checks do."
	^ work ifNil: [ work := capacity workBudget ]
]

{ #category : #configuring }
GtsV2ContentRead >> canonicalFeed: aFeed [
	"A stand-in for the canonical check of the segments, answering decorate:ordinal: for the outcome of a segment; for tests only."
	canonicalFeed := aFeed
]

{ #category : #configuring }
GtsV2ContentRead >> labelling: aLabellingSource [
	"The source of the content digests of the folds of the read; the labelling run of the read is the default."
	labelling := aLabellingSource
]

{ #category : #reading }
GtsV2ContentRead >> result [
	"The read_result of P7 1.1 as nested arrays. A debit that a credit cannot cover signals GtsV2BudgetExhausted and the caller's signal signals GtsV2ReadCancelled; no result is then returned."
	| budget wire result |
	capacity access = 'sparse' ifTrue: [ GtsV2EnvelopeError signal: 'the access sparse answers a query and returns no read result' ].
	budget := capacity payloadBudget registryVersion: registryVersion; yourself.
	report := GtsV2WireFindings on: bytes budget: budget held: held trusted: trusted work: self workBudget.
	report readerRegistry: registryVersion.
	report profiles: profiles.
	report forward: capacity access = 'forward'.
	report sealedReader: (GtsV2SealedReader read: bytes
		segmentKeys: (sealingKeys ifNil: [ #() ] ifNotNil: [ :keys | keys first ])
		recipientKeys: (sealingKeys ifNil: [ #() ] ifNotNil: [ :keys | keys second ])
		work: self workBudget payloadBudget: budget copy registry: registryVersion).
	wire := GtsV2Wire inspect: bytes budget: budget.
	wire readerGenerations: readers.
	wire collectFindings: report work: self workBudget.
	report isLegacy ifTrue: [ GtsV2EnvelopeError signal: 'the legacy reader has a separate result' ].
	labelling ifNil: [
		labelling := capacity access = 'forward'
			ifTrue: [ GtsV2ForwardLabelling new ]
			ifFalse: [ GtsV2LabellingSource on: report work: self workBudget capacity: capacity ] ].
	result := { readers. registryVersion. profiles. capacity record. marks. report verificationInputs.
		(GtsV2FileResult from: report labelling: labelling canonicalFeed: (canonicalFeed ifNil: [
			GtsV2CanonicalFeed report: report bytes: bytes holdsEncoder: holdsReferenceEncoder = true capacity: capacity ])) record }.
	self workBudget boundary.
	built := result.
	^ result
]

{ #category : #accessing }
GtsV2ContentRead >> wireReport [
	"The GtsV2WireFindings of the last result, which keeps the facts of the wire read that the record omits, or nil before the first result."
	^ report
]

{ #category : #reading }
GtsV2ContentRead >> stringIndexesAt: ordinal [
	"The admitted string indexes of a segment of the last result, each a dictionary with its position, effective identifier, content values and the verdict #verified, #unverified or #contradicted of the comparison of P5-23f."
	^ report ifNil: [ GtsV2EnvelopeError signal: 'the read has no result yet' ] ifNotNil: [ report stringIndexesAt: ordinal ]
]

{ #category : #selecting }
GtsV2ContentRead >> selectStringIndexInSegment: ordinal target: target literal: literal probeLimit: limit bytes: input capacity: aCapacity trusted: trustedKeys held: heldKeys [
	"P7 3.9b: the decision for one literal against the unit occurrence of the target tuple { position. member option. { algorithm. digest }. length }, answered as { decision. target. index identifier option. signer option }. The receiver is the retained evidence of a whole read; it answers unknown for inputs other than those that read was made under: the same bytes, capacity, trusted keys, held keys and registry version. Signals GtsV2EnvelopeError for a target that is not a well-formed tuple."
	^ GtsV2StringIndexSelection
		evidence: built
		report: report
		in: ordinal
		target: target
		literal: literal
		probeLimit: limit
		matching: (bytes = input and: [ capacity record = aCapacity record and: [
			trusted asArray = trustedKeys asArray and: [ held asArray = heldKeys asArray and: [ registryVersion >= 3 ] ] ] ])
		capacity: aCapacity
]

{ #category : #reading }
GtsV2ContentRead >> encoding [
	^ GtsCborWriter encode: self result
]
