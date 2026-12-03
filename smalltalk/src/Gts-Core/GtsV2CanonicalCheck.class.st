"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalCheck,
	#superclass : #Object,
	#instVars : [ 'report', 'bytes', 'ordinal', 'outcome', 'holdsEncoder', 'events', 'items', 'fold', 'graph', 'difference', 'lastDetail' ],
	#classVars : [ 'CheckCodes' ],
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2CanonicalCheck class >> checkCodes [
	^ CheckCodes ifNil: [ CheckCodes := Dictionary new
		at: #header put: 1; at: #frame_sequence put: 2; at: #terms put: 3; at: #rows put: 4; at: #value_region put: 5;
		at: #blob_region put: 6; at: #bindings put: 7; at: #suppression put: 8; at: #commit put: 9; at: #index put: 10;
		at: #labelling put: 11; at: #content_digest put: 12; yourself ]
]

{ #category : #'instance creation' }
GtsV2CanonicalCheck class >> report: aWireFindings bytes: input ordinal: anOrdinal outcome: aLabellingOutcome holdsEncoder: aBoolean [
	"The canonical check of the segment at an ordinal, which claims the canonical form (P7 4.6): report is the wire read that retained the segment's events, input the bytes of the read, outcome the labelling outcome of the own fold of the segment (GtsV2LabellingSource outcomeOfSegment:), and aBoolean whether the reader holds the reference encoder. Answer #result on the instance for the canonical_result record { claimed. structure. labelling. storage. first difference }."
	^ self new setReport: aWireFindings bytes: input ordinal: anOrdinal outcome: aLabellingOutcome holdsEncoder: aBoolean
]

{ #category : #constants }
GtsV2CanonicalCheck class >> notClaimed [
	^ { false. #(2 5). #(2 5). #(2 5). #(1) }
]

{ #category : #constants }
GtsV2CanonicalCheck class >> itemLimit [
	^ { true. #(2 2). #(2 2). #(2 2). #(1) }
]

{ #category : #constants }
GtsV2CanonicalCheck class >> accessNotChecked [
	^ { true. #(2 6). #(2 6). #(2 6). #(1) }
]

{ #category : #initialization }
GtsV2CanonicalCheck >> setReport: aWireFindings bytes: input ordinal: anOrdinal outcome: anOutcome holdsEncoder: aBoolean [
	report := aWireFindings.
	bytes := input.
	ordinal := anOrdinal.
	outcome := anOutcome.
	holdsEncoder := aBoolean.
	events := report labellingEventsAt: ordinal
]

{ #category : #accessing }
GtsV2CanonicalCheck >> difference [
	"The first difference { check. position } once the result is computed, or nil."
	^ difference
]

{ #category : #accessing }
GtsV2CanonicalCheck >> lastDetail [ ^ lastDetail ]

{ #category : #accessing }
GtsV2CanonicalCheck >> events [ ^ events ]

{ #category : #accessing }
GtsV2CanonicalCheck >> items [ ^ items ]

{ #category : #accessing }
GtsV2CanonicalCheck >> graph [ ^ graph ]

{ #category : #checking }
GtsV2CanonicalCheck >> result [
	"The canonical_result record of the segment."
	| structureResult labellingResult storageResult first |
	events ifNil: [ ^ self class notClaimed ].
	structureResult := self structureLevel.
	labellingResult := self labellingLevel.
	storageResult := self storageLevel.
	first := difference ifNil: [ #(1) ] ifNotNil: [ :found | { 2. { (self class checkCodes at: found first). found second } } ].
	^ { true. structureResult. labellingResult. storageResult. first }
]

{ #category : #private }
GtsV2CanonicalCheck >> offerDifference: check position: position [
	(difference isNil or: [ position < difference second ]) ifTrue: [ difference := { check. position } ]
]

{ #category : #private }
GtsV2CanonicalCheck >> states: difference [
	^ difference ifNil: [ #(1) ] ifNotNil: [ #(3) ]
]

{ #category : #items }
GtsV2CanonicalCheck >> buildItems [
	"The items of the segment as the structure check judges them, with the byte ranges of each frame's fields in raw."
	| raw counted |
	raw := Dictionary new.
	counted := self countedPositions.
	items := (events withIndexCollect: [ :event :index |
		| position kind item |
		position := index - 1.
		kind := event kind == #header
			ifTrue: [ #header ]
			ifFalse: [ event kind == #framingGap ifTrue: [ #damagedRegion ] ifFalse: [ event kind ] ].
		item := GtsV2CanonicalItem kind: kind size: event end - event offset.
		item counted: (counted includes: position).
		(event frame notNil and: [ event problem isNil ]) ifTrue: [ self fill: item from: event raw: raw position: position ].
		item ]) asArray.
	^ raw
]

{ #category : #items }
GtsV2CanonicalCheck >> fill: item from: event raw: raw position: position [
	| spans decoded |
	item frameType: event frameType.
	item identifier: event frame storedIdentifier.
	spans := GtsV2CanonicalWire spansOf: bytes from: event offset + 1 to: event end.
	(spans isNil or: [ spans size ~= 11 ]) ifTrue: [ ^ self ].
	raw at: position put: spans.
	item content: (bytes copyFrom: (spans at: 5) first to: (spans at: 5) second).
	(event payload notNil and: [ event payload state == #verified ]) ifFalse: [ ^ self ].
	decoded := event payload decoded ifNil: [ self decodedOf: spans ].
	decoded ifNotNil: [ item decoded: decoded asByteArray ].
	(item frameType = 13 and: [ decoded notNil ]) ifTrue: [
		item members: ([ (GtsV2BlobFold membersOfFrameType: 13 content: event frame content bytes: decoded asByteArray) collect: [ :member | member first ] ]
			on: Error do: [ :error | nil ]) ]
]

{ #category : #items }
GtsV2CanonicalCheck >> decodedOf: spans [
	"The decoded payload of a frame from its stored form, for a frame the wire read did not keep decoded."
	| storage field length |
	[ storage := GtsCborReader decode: (bytes copyFrom: (spans at: 8) first to: (spans at: 8) second).
	field := GtsCborReader decode: (bytes copyFrom: (spans at: 9) first to: (spans at: 9) second).
	length := GtsCborReader decode: (bytes copyFrom: (spans at: 6) first to: (spans at: 6) second).
	storage first = 1 ifTrue: [ ^ field ].
	^ GtsZstd decompress: field expectedSize: length ] on: Error do: [ :error | ^ nil ]
]

{ #category : #items }
GtsV2CanonicalCheck >> countedPositions [
	"The positions of the ordinary frames that are opaque or carry a finding that P7 4.6 counts."
	| counted position |
	counted := Set new.
	position := 0.
	events do: [ :event |
		| records |
		(event frame notNil and: [ event frameType ~= 16 ]) ifTrue: [
			((report wireFoldStateAt: event offset) ifNil: [ #(1) ]) first = 3 ifTrue: [ counted add: position ].
			records := report frameFindingsAt: event offset.
			(records anySatisfy: [ :record | self counts: record ]) ifTrue: [ counted add: position ].
			event link == #healed ifTrue: [ counted add: position ] ].
		position := position + 1 ].
	(report segmentFindingsAt: ordinal) do: [ :record |
		((record fourth size = 2) and: [ self counts: record ]) ifTrue: [ counted add: record fourth second ] ].
	^ counted
]

{ #category : #items }
GtsV2CanonicalCheck >> counts: record [
	| code reason |
	code := record first.
	reason := record second size = 2 ifTrue: [ record second second ].
	(#(15 16 13 21 22 24 7 25 23 44) includes: code) ifTrue: [ ^ true ].
	code = 18 ifTrue: [ ^ (#(19 23 20) includes: reason) not ].
	code = 19 ifTrue: [ ^ #(24 26) includes: reason ].
	^ false
]

{ #category : #capacity }
GtsV2CanonicalCheck >> refusedPayloads [
	^ events select: [ :event |
		event payload notNil and: [ event payload state == #unchecked and: [
			#('stored_size' 'decoded_size' 'total_decoded') includes: event payload reason ] ] ]
]

{ #category : #capacity }
GtsV2CanonicalCheck >> refusedValueRebuild [
	"Whether a value declaration of the segment has the rebuild state refused (P7 4.6, CAPACITY)."
	^ ((report labellingContentAt: ordinal) at: #values) anySatisfy: [ :value | value fourth first = 3 ]
]

{ #category : #capacity }
GtsV2CanonicalCheck >> exceeded: reasons [
	"Whether a frame or the segment carries an exceeds_capacity finding of one of the reasons."
	| records |
	records := (report segmentFindingsAt: ordinal) asOrderedCollection.
	events do: [ :event | event frame ifNotNil: [ records addAll: (report frameFindingsAt: event offset) ] ].
	^ records anySatisfy: [ :record | record first = 20 and: [ record second size = 2 and: [ reasons includes: record second second ] ] ]
]

{ #category : #fold }
GtsV2CanonicalCheck >> ownFold [
	^ fold ifNil: [ fold := outcome labelled ifNotNil: [ :pair | pair first ] ifNil: [ (GtsV2LabellingContent on: report) ownFoldOf: ordinal ] ]
]

{ #category : #fold }
GtsV2CanonicalCheck >> rowOf: line [
	"A row { #quad. s. p. o. g } and the like from a line of the fold { kind. pooled terms. graph. count }."
	| code terms |
	code := line first.
	terms := line second.
	code = 16r40 ifTrue: [ ^ { #quad. terms first. terms second. terms third. line third } ].
	code = 16r41 ifTrue: [ ^ { #reifierBinding. terms first. terms second. line third } ].
	code = 16r42 ifTrue: [ ^ { #annotation. terms first. terms second. terms third. line third. line fourth } ].
	^ { #graph. terms first }
]

{ #category : #fold }
GtsV2CanonicalCheck >> recordRefsOf: records [
	"The pooled terms that the bindings and suppression entries name, a ground triple naming its components."
	| refs pending |
	records ifNil: [ ^ #() ].
	refs := OrderedCollection new.
	pending := OrderedCollection new.
	records boundBindings do: [ :binding | pending add: binding first ].
	records suppressionEntries do: [ :entry | pending addAll: entry second; addAll: (entry third ifNil: [ #() ] ifNotNil: [ :name | { name } ]) ].
	[ pending isEmpty ] whileFalse: [
		| leaf |
		leaf := pending removeFirst.
		leaf isInteger
			ifTrue: [ refs add: leaf ]
			ifFalse: [
				| term |
				term := records groundTerms at: leaf second + 1.
				term first = #gtriple ifTrue: [ pending add: term second; add: term third; add: term fourth ] ] ].
	^ refs
]

{ #category : #fold }
GtsV2CanonicalCheck >> canonicalGraph [
	| source typed |
	source := self ownFold.
	typed := Dictionary new.
	source typedValues do: [ :value | typed at: value first put: value third ].
	^ graph := GtsV2CanonicalGraph
		pool: [ :ref | source keyAt: ref ]
		rows: (source lines collect: [ :line | self rowOf: line ])
		records: (self recordRefsOf: source records)
		values: typed
]

{ #category : #fold }
GtsV2CanonicalCheck >> verifiedBlobs [
	"The bytes of each present blob of the own fold by name { 1. digest }: a blob unit that verifies, or a recipe that rebuilds from verified units of earlier positions (P4)."
	| content units found frames |
	content := report labellingContentAt: ordinal.
	frames := content at: #blobs.
	units := Dictionary new.
	found := Dictionary new.
	frames do: [ :frame |
		frame second do: [ :member |
			(member first between: 1 and: 2) ifTrue: [
				(GtsBlake3 deriveWith: 'gts2 unit' bytes: member fourth) = member second ifTrue: [
					units at: member second ifAbsentPut: [ member fourth ] ].
				(member first = 2 and: [ (units includesKey: member second) ]) ifTrue: [ found at: { 1. member second } put: (units at: member second) ] ].
			member first = 3 ifTrue: [
				| parts |
				parts := member fifth collect: [ :entry | units at: entry first ifAbsent: [ nil ] ].
				(parts noneSatisfy: [ :part | part isNil ]) ifTrue: [
					| whole |
					whole := ByteArray streamContents: [ :stream | parts do: [ :part | stream nextPutAll: part ] ].
					(GtsBlake3 deriveWith: 'gts2 unit' bytes: whole) = member second ifTrue: [ found at: { 1. member second } put: whole ] ] ] ] ].
	^ found
]

{ #category : #levels }
GtsV2CanonicalCheck >> structureLevel [
	"The structure level of the canonical_result: verified [1], failed [3] or unchecked for capacity [2 2]."
	| structure header encodedHeader opener refused |
	refused := self refusedPayloads.
	(refused notEmpty or: [ self exceeded: #(89 90) ]) ifTrue: [ ^ #(2 2) ].
	self buildItems.
	structure := GtsV2CanonicalStructure items: items.
	header := [ GtsCborReader decode: (bytes copyFrom: events first offset + 1 to: events first end) ] on: Error do: [ :error | nil ].
	encodedHeader := header isArray ifTrue: [ { 1. 2. 1. 1. header fifth. #(2 1). #(1) } ].
	(header isNil or: [ header ~= encodedHeader or: [ items first kind ~~ #header ] ]) ifTrue: [
		self offerDifference: #header position: 0.
		^ #(3) ].
	opener := GtsBlake3 deriveWith: 'gts2 header' bytes: (GtsCborWriter encode: encodedHeader).
	items doWithIndex: [ :item :index |
		(item isCounted and: [ item frameType ~= 16 ]) ifTrue: [
			| found |
			found := structure firstWithIncompleteFold: index - 1.
			self offerDifference: found first position: found second.
			^ #(3) ] ].
	[ self compareFold: structure opener: opener ]
		on: GtsV2CanonicalMismatch
		do: [ :mismatch |
			lastDetail := mismatch detail.
			self offerDifference: mismatch check position: mismatch position.
			^ #(3) ].
	^ #(1)
]

{ #category : #levels }
GtsV2CanonicalCheck >> compareFold: structure opener: opener [
	| source built leaves claims regions head root statistics digest expected index |
	source := self ownFold.
	built := self canonicalGraph.
	claims := GtsV2CanonicalIndex new.
	leaves := GtsV2Range new.
	leaves add: opener.
	regions := {
		0 -> (GtsV2CanonicalBlobs valueFramesOf: built valueOctets).
		13 -> (GtsV2CanonicalBlobs blobFramesOf: source blobEntries verified: self verifiedBlobs).
		nil -> built frames.
		nil -> (source records
			ifNil: [ #() ]
			ifNotNil: [ :records | GtsV2CanonicalRecords framesOfBindings: records boundBindings asArray suppressions: records suppressionEntries asArray ground: records groundTerms ids: built termIds ]) }.
	regions do: [ :region |
		region value do: [ :frame |
			| kind |
			kind := (frame first = 13 and: [ region key notNil ]) ifTrue: [ region key ] ifFalse: [ frame first ].
			leaves add: (structure frame: kind encoded: frame labelled: false).
			claims add: frame ] ].
	root := leaves root.
	expected := { 14. { leaves leafCount - 1. root }. #[] }.
	head := structure frame: 14 encoded: expected labelled: false.
	leaves add: head.
	claims add: expected.
	statistics := { source lineCount. source recordCount. (built terms count: [ :term | term first = 3 ]) }.
	digest := outcome labelled ifNotNil: [ ByteArray new: 32 ].
	root := leaves root.
	index := { 15. { leaves leafCount - 1. head }. (claims payloadStatistics: statistics root: root digest: digest) }.
	structure frame: 15 encoded: index labelled: digest notNil.
	structure finish
]

{ #category : #levels }
GtsV2CanonicalCheck >> labellingLevel [
	"The labelling level: verified [1], failed [3], unchecked for capacity [2 2] or because the labelling was refused [2 3]."
	| found claim |
	((self refusedPayloads anySatisfy: [ :event | event frameType notNil and: [ (#(14 15 16) includes: event frameType) not ] ])
		or: [ self refusedValueRebuild or: [ self exceeded: #(90) ] ]) ifTrue: [ ^ #(2 2) ].
	claim := self lastIndexClaim.
	(claim notNil and: [ claim first = #refused ]) ifTrue: [ ^ #(2 2) ].
	outcome labelled ifNil: [ ^ #(2 3) ].
	found := self labellingDifference: (claim ifNotNil: [ :pair | pair first = #refused ifTrue: [ nil ] ifFalse: [ pair ] ]).
	found ifNotNil: [ self offerDifference: found first position: found second ].
	^ self states: found
]

{ #category : #levels }
GtsV2CanonicalCheck >> lastIndexClaim [
	"{ position. digest or nil } of the last index frame whose claim the wire read decoded, { #refused } when its payload was refused for capacity, or nil."
	| last |
	last := nil.
	events withIndexDo: [ :event :index |
		event frameType = 15 ifTrue: [
			(event payload notNil and: [ event payload state == #unchecked and: [
				#('stored_size' 'decoded_size' 'total_decoded') includes: event payload reason ] ])
				ifTrue: [ last := { #refused } ]
				ifFalse: [
					(report indexClaimAt: event offset) ifNotNil: [ :claim |
						(claim isArray and: [ claim size = 6 ]) ifTrue: [
							| option |
							option := claim at: 5.
							option size = 2 ifTrue: [ last := { index - 1. option second } ].
							option size = 1 ifTrue: [ last := { index - 1. nil } ] ] ] ] ] ].
	^ last
]

{ #category : #levels }
GtsV2CanonicalCheck >> labellingDifference: claim [
	"The first difference of the labelling level { check. position } or nil (P7 4.6): the stored blank labels against the canonical positions, then the content digest of the last index."
	| difference labellingDigest structure |
	structure := self difference.
	difference := self labelDifference.
	labellingDigest := outcome labelled second digest.
	(claim notNil and: [ claim second ~= labellingDigest and: [ (claim second notNil or: [ structure isNil or: [ claim first <= structure second ] ]) and: [ difference isNil or: [ claim first < difference second ] ] ] ]) ifTrue: [
		^ { #content_digest. claim first } ].
	^ difference
]

{ #category : #levels }
GtsV2CanonicalCheck >> labelDifference [
	| source positions stored images moved defined nodeSources |
	source := self ownFold.
	positions := Dictionary new.
	nodeSources := source input nodeSources.
	source blankNodes keysDo: [ :ref |
		| node |
		node := nodeSources indexOf: (source blankSourceOf: (source keyAt: ref)).
		(outcome labelled second positions at: node ifAbsent: [ nil ]) ifNotNil: [ :position | positions at: ref put: position ] ].
	stored := Dictionary new.
	positions keys asSortedCollection do: [ :ref |
		| label |
		label := (source keyAt: ref) third.
		stored at: label put: ((stored includesKey: label) ifTrue: [ nil ] ifFalse: [ ref ]) ].
	images := Dictionary new.
	positions keysAndValuesDo: [ :ref :position | images at: ref put: (stored at: (GtsCborWriter encode: position) ifAbsent: [ nil ]) ].
	moved := (images keys select: [ :ref | (images at: ref) ~= ref ]) asSet.
	moved isEmpty ifTrue: [ ^ nil ].
	defined := Dictionary new.
	images keysAndValuesDo: [ :ref :image | image ifNotNil: [ defined at: ref put: image ] ].
	(defined size = images size and: [ self preservedBy: defined ]) ifTrue: [ ^ nil ].
	self blankOrigins do: [ :origin |
		(moved includes: origin first) ifTrue: [ ^ { #labelling. origin second } ] ].
	GtsArchiveError signal: 'canonical labelling requires the blank origins of the own fold'
]

{ #category : #levels }
GtsV2CanonicalCheck >> blankOrigins [
	"{ pooled blank. item position } in dictionary order for the blank terms the segment's terms frames declare."
	| source terms id origins |
	source := self ownFold.
	terms := source graph termsOf: 0.
	id := 0.
	origins := OrderedCollection new.
	((report labellingContentAt: ordinal) at: #graph) do: [ :entry |
		entry first = #reserve ifTrue: [ id := id + ((entry at: 3) inject: 0 into: [ :sum :run | sum + run second ]) ].
		entry first = #terms ifTrue: [
			(terms wireTermsOf: (entry at: 4)) do: [ :wire |
				wire first = 3 ifTrue: [ (terms resolvedId: id) ifNotNil: [ :ref | origins add: { ref. entry second } ] ].
				id := id + 1 ] ] ].
	^ origins
]

{ #category : #levels }
GtsV2CanonicalCheck >> preservedBy: defined [
	"Whether the fold is unchanged by the images of its blank nodes (P7 4.6)."
	| source images rows records bindings suppressions values ground known |
	source := self ownFold.
	records := source records.
	images := Dictionary newFrom: defined.
	ground := records ifNil: [ #() ] ifNotNil: [ :found | found groundTerms ].
	known := Dictionary new.
	ground doWithIndex: [ :term :index | known at: term put: { #ground. index - 1 } ].
	rows := (source lines collect: [ :line | self rowOf: line ]) asSet.
	bindings := records ifNil: [ #() ] ifNotNil: [ :found | found boundBindings asSet ].
	suppressions := records ifNil: [ #() ] ifNotNil: [ :found | found suppressionEntries asSet ].
	values := (source typedValues collect: [ :value | { value first. value third } ]) asSet.
	^ [
		(rows allSatisfy: [ :row | rows includes: (self remap: row with: [ :ref | self image: ref in: images ground: ground known: known ]) ])
			and: [ (bindings allSatisfy: [ :binding |
				bindings includes: { (self image: binding first in: images ground: ground known: known). binding second } ])
			and: [ (suppressions allSatisfy: [ :entry |
				suppressions includes: { entry first. (entry second collect: [ :leaf | self image: leaf in: images ground: ground known: known ]).
					(entry third ifNotNil: [ :name | self image: name in: images ground: ground known: known ]). entry fourth } ])
			and: [ values allSatisfy: [ :value |
				values includes: { (self image: value first in: images ground: ground known: known). value second } ] ] ] ] ]
		on: GtsV2CanonicalMissingImage do: [ :missing | false ]
]

{ #category : #levels }
GtsV2CanonicalCheck >> remap: row with: block [
	| mapped |
	mapped := row collect: [ :each | each isInteger ifTrue: [ block value: each ] ifFalse: [ each ] ].
	row first = #annotation ifTrue: [ mapped at: 6 put: row sixth ].
	^ mapped
]

{ #category : #levels }
GtsV2CanonicalCheck >> image: leaf in: images ground: ground known: known [
	"The image of a term or ground leaf under the blank-node permutation; signals GtsV2CanonicalMissingImage when a term has none."
	| value image |
	images at: leaf ifPresent: [ :found | ^ found ].
	leaf isInteger
		ifTrue: [
			value := self ownFold keyAt: leaf.
			value first = #triple
				ifTrue: [
					image := self ownFold graph lookup: { #triple. (self image: value second in: images ground: ground known: known). value third.
						(self image: value fourth in: images ground: ground known: known) }.
					image ifNil: [ GtsV2CanonicalMissingImage new signal ] ]
				ifFalse: [
					value first = #blank ifTrue: [ GtsV2CanonicalMissingImage new signal ].
					image := leaf ] ]
		ifFalse: [
			value := ground at: leaf second + 1.
			value first = #gtriple
				ifTrue: [
					image := known at: { #gtriple. (self image: value second in: images ground: ground known: known). value third.
						(self image: value fourth in: images ground: ground known: known) } ifAbsent: [ GtsV2CanonicalMissingImage new signal ] ]
				ifFalse: [ image := leaf ] ].
	images at: leaf put: image.
	^ image
]

{ #category : #levels }
GtsV2CanonicalCheck >> storageLevel [
	"The storage level (P7 4.4): verified [1], failed [3], unchecked for capacity [2 2] or because the reader does not hold the reference encoder [2 4]."
	(self refusedPayloads anySatisfy: [ :event | event frameType ~= 16 ]) ifTrue: [ ^ #(2 2) ].
	holdsEncoder ifFalse: [ ^ #(2 4) ].
	^ self storageVerified ifTrue: [ #(1) ] ifFalse: [ #(3) ]
]

{ #category : #levels }
GtsV2CanonicalCheck >> storageVerified [
	"Whether every stored form of the segment equals its canonical bytes: each frame's storage and payload by the storage choice, the parity frames, the offsets item and the locator; the last commit keeps its stored signatures."
	| raw lastCommit rebuilt closing placed offsets locator canonical last opener |
	items ifNil: [ raw := self buildItems ] ifNotNil: [ raw := self buildItems ].
	(items isEmpty or: [ items first kind ~~ #header ]) ifTrue: [ ^ false ].
	opener := events first effectiveIdentifier.
	opener ifNil: [ ^ false ].
	lastCommit := nil.
	items doWithIndex: [ :item :index | item frameType = 14 ifTrue: [ lastCommit := index - 1 ] ].
	rebuilt := OrderedCollection with: { (bytes copyFrom: events first offset + 1 to: events first end). nil }.
	closing := nil.
	2 to: items size do: [ :at |
		| item event spans signatures identity |
		item := items at: at.
		event := events at: at.
		(item kind == #offsets or: [ item kind == #locator ]) ifFalse: [
			(item kind ~~ #frame or: [ item content isNil ]) ifTrue: [ ^ false ].
			item frameType = 16 ifFalse: [
				item decoded isNil ifTrue: [ ^ false ].
				item frameType = 15 ifTrue: [ closing := rebuilt size ].
				spans := raw at: at - 1.
				signatures := (at - 1) = lastCommit
					ifTrue: [ bytes copyFrom: (spans at: 11) first to: (spans at: 11) second ]
					ifFalse: [ #[16r80] ].
				identity := bytes copyFrom: (spans at: 2) first to: (spans at: 7) second.
				rebuilt add: { (GtsV2CanonicalStorage frameFor: identity decoded: item decoded identifier: item identifier signatures: signatures). item identifier } ] ] ].
	closing ifNil: [ ^ false ].
	placed := GtsV2CanonicalStorage placeParity: rebuilt asArray opener: opener closing: closing.
	placed second ifNil: [ ^ false ].
	offsets := GtsCborWriter encode: { 4. (placed first collect: [ :each | each size ]) asArray }.
	locator := #[16r82 3 16r1B] , (((placed first copyFrom: placed second + 1 to: placed first size) inject: 0 into: [ :sum :each | sum + each size ]) + offsets size asByteArrayOfSize: 8).
	canonical := ByteArray streamContents: [ :stream |
		placed first do: [ :each | stream nextPutAll: each ].
		stream nextPutAll: offsets; nextPutAll: locator ].
	last := events last.
	^ (bytes copyFrom: events first offset + 1 to: last end) = canonical
]
