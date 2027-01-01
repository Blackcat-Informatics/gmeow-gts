"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ContentRead,
	#superclass : #Object,
	#instVars : [ 'canonicalFeed', 'sealingKeys', 'bytes', 'capacity', 'readers', 'registryVersion', 'profiles', 'marks', 'trusted', 'held', 'work', 'labelling', 'holdsReferenceEncoder', 'report', 'built', 'wire', 'payload', 'nested', 'nestedResults' ],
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
	nested := false.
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
	"The profiles the reader implements, as { profile. checks } records: dist (1) with up to 5 checks, evidence (2) with up to 8, stream (3) with up to 2, bundle (4) with up to 5, files (5) with up to 11, container (6) with up to 17 and rollset (7) with up to 6. A profile that a segment declares and the reader does not implement is reported as not checked; a claim of another profile, or of more checks than this reader runs, is refused."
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
	| budget result |
	capacity access = 'sparse' ifTrue: [ GtsV2EnvelopeError signal: 'the access sparse answers a query and returns no read result' ].
	budget := capacity payloadBudget registryVersion: registryVersion; yourself.
	report := GtsV2WireFindings on: bytes budget: budget held: held trusted: trusted work: self workBudget.
	report readerRegistry: registryVersion.
	report profiles: profiles.
	report forward: capacity access = 'forward'.
	report sealedReader: (GtsV2SealedReader read: bytes
		segmentKeys: (sealingKeys ifNil: [ #() ] ifNotNil: [ :keys | keys first ])
		recipientKeys: (sealingKeys ifNil: [ #() ] ifNotNil: [ :keys | keys second ])
		work: self workBudget payloadBudget: budget copy registry: registryVersion forward: capacity access = 'forward').
	payload := budget.
	wire := GtsV2Wire inspect: bytes budget: budget.
	wire readerGenerations: readers.
	wire collectFindings: report work: self workBudget.
	report isLegacy ifTrue: [
		"A nested read of a first-generation file gives no second-generation file_result (PF-bundle check 4)."
		nested ifTrue: [ ^ nil ].
		"P9-3: the first-generation reader's result, unchanged, in the variant first_generation."
		result := { readers. registryVersion. profiles. capacity record. marks. report verificationInputs.
			{ 1. self firstGenerationResult } }.
		self workBudget boundary.
		built := result.
		^ result ].
	labelling ifNil: [
		labelling := capacity access = 'forward'
			ifTrue: [ GtsV2ForwardLabelling new ]
			ifFalse: [ GtsV2LabellingSource on: report work: self workBudget capacity: capacity ] ].
	result := { readers. registryVersion. profiles. capacity record. marks. report verificationInputs.
		(GtsV2FileResult from: report labelling: labelling canonicalFeed: (canonicalFeed ifNil: [
			GtsV2CanonicalFeed report: report bytes: bytes holdsEncoder: holdsReferenceEncoder = true capacity: capacity ]))
				bundleReader: (nested ifFalse: [ self ]);
				record }.
	self workBudget boundary.
	built := result.
	^ result
]

{ #category : #reading }
GtsV2ContentRead >> firstGenerationResult [
	"The result of this package's first-generation reader (S1) over the input, in that reader's own form (P9-3, P9-4): the deterministic CBOR array [nquads, diagnostics], where nquads is the text of the folded graph in N-Quads and each diagnostic is [code, detail, frame_index], the index being null when the diagnostic names no frame. No rule of the second generation applies."
	| graph |
	graph := GtsReader read: bytes.
	^ GtsCborWriter encode: {
		GtsNQuads toNQuads: graph.
		(graph diagnostics collect: [ :diagnostic |
			{ diagnostic code. diagnostic detail. diagnostic frameIndex } ]) asArray }
]

{ #category : #'nested reads' }
GtsV2ContentRead >> nestedReadOf: aByteArray capacity: aReadCapacity [
	"The nested read of PF-bundle section 4 of a nested file: the registry version, inputs, marks, profiles and sealing input of this read, the given capacity, and this read's work budget, which the outer read and all its nested reads share. Its result runs no check of PF-bundle; the traversal of the outer read judges the tree."
	^ (self class on: aByteArray)
		capacity: aReadCapacity;
		readers: readers registryVersion: registryVersion;
		profiles: profiles marks: marks;
		trusted: trusted held: held;
		setSealingKeys: sealingKeys;
		holdsReferenceEncoder: holdsReferenceEncoder;
		work: self workBudget;
		beNested;
		yourself
]

{ #category : #'nested reads' }
GtsV2ContentRead >> nestedResults [
	"The nested_results of the last result: { name. depth. read_result } of each nested file that the read made, by ascending depth and, within a depth, by ascending E(name) (PF-bundle-12), as nested arrays. It is empty when the read made no nested read. Signals GtsV2EnvelopeError when a nested file is of the first generation."
	nestedResults ifNil: [ ^ #() ].
	nestedResults do: [ :record |
		record third ifNil: [ GtsV2EnvelopeError signal: 'a nested file of the first generation has no nested read result' ] ].
	^ nestedResults
]

{ #category : #'nested reads' }
GtsV2ContentRead >> nestedResults: records [
	nestedResults := records
]

{ #category : #'nested reads' }
GtsV2ContentRead >> beNested [
	nested := true
]

{ #category : #'nested reads' }
GtsV2ContentRead >> setSealingKeys: keys [
	sealingKeys := keys
]

{ #category : #'nested reads' }
GtsV2ContentRead >> usage [
	"What the last result consumed of the five per-read values that the reads of a PF-bundle traversal share: { items_per_read. decoded_bytes_per_read. rebuilt_bytes_per_read. formed_bytes_per_read. labelled_bytes_per_read }. The two work credits are shared through the work budget itself. A first-generation file runs no labelling and weighs nothing."
	| spent |
	"The wire pass charges its own copy of the payload budget, so the totals come from the budget that a pass over the events leaves."
	spent := wire payloadBudgetAfterEventsDo: [ :event | ] decodedWhen: [ :event | false ].
	^ { wire delimitedItems. spent decodedTotal. report labellingSubject blobFold rebuiltTotal. report formedTotal. (labelling ifNil: [ 0 ] ifNotNil: [ :source | source usedWeight ]) }
]

{ #category : #'nested reads' }
GtsV2ContentRead >> foldOfFile [
	"The fold of the whole file of the last result, or nil when the file has no fold (no segment, or a read that ended before its first segment)."
	(report segmentCount = 0 or: [ report fileEnd = 7 ]) ifTrue: [ ^ nil ].
	^ labelling foldOfFile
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
