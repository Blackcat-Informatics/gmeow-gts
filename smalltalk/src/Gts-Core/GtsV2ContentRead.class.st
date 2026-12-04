"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ContentRead,
	#superclass : #Object,
	#instVars : [ 'canonicalFeed', 'sealingKeys', 'bytes', 'capacity', 'readers', 'registryVersion', 'profiles', 'marks', 'trusted', 'held', 'work', 'labelling', 'holdsReferenceEncoder' ],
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
	"The profiles the reader implements, as { profile. version } records; this reader checks none, so a profile a segment declares is reported as not checked."
	records isEmpty ifFalse: [ GtsV2EnvelopeError signal: 'this reader implements no profile check' ].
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
	| report budget wire result |
	capacity access = 'whole' ifFalse: [ GtsV2EnvelopeError signal: 'only the access whole is read' ].
	budget := capacity payloadBudget registryVersion: registryVersion; yourself.
	report := GtsV2WireFindings on: bytes budget: budget held: held trusted: trusted work: self workBudget.
	report readerRegistry: registryVersion.
	report sealedReader: (GtsV2SealedReader read: bytes
		segmentKeys: (sealingKeys ifNil: [ #() ] ifNotNil: [ :keys | keys first ])
		recipientKeys: (sealingKeys ifNil: [ #() ] ifNotNil: [ :keys | keys second ])
		work: self workBudget payloadBudget: budget copy registry: registryVersion).
	wire := GtsV2Wire inspect: bytes budget: budget.
	wire readerGenerations: readers.
	wire collectFindings: report work: self workBudget.
	report isLegacy ifTrue: [ GtsV2EnvelopeError signal: 'the legacy reader has a separate result' ].
	labelling ifNil: [ labelling := GtsV2LabellingSource on: report work: self workBudget capacity: capacity ].
	result := { readers. registryVersion. profiles. capacity record. marks. report verificationInputs.
		(GtsV2FileResult from: report labelling: labelling canonicalFeed: (canonicalFeed ifNil: [
			GtsV2CanonicalFeed report: report bytes: bytes holdsEncoder: holdsReferenceEncoder = true ])) record }.
	self workBudget boundary.
	^ result
]

{ #category : #reading }
GtsV2ContentRead >> encoding [
	^ GtsCborWriter encode: self result
]
