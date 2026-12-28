"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedOpening,
	#superclass : #Object,
	#instVars : [ 'input', 'work', 'failedOpenings', 'totalBudget', 'headerIdentifier', 'newer', 'items', 'table', 'under', 'resolved', 'frames', 'keyCache', 'views', 'maxInnerType', 'readerRegistry', 'clearStops' ],
	#category : #'Gts-Core'
}

{ #category : #constants }
GtsV2SealedOpening class >> maxKeyContext [
	^ 64
]

{ #category : #constants }
GtsV2SealedOpening class >> maxFailedOpenings [
	^ 1 bitShift: 10
]

{ #category : #constants }
GtsV2SealedOpening class >> maxSealedPayload [
	^ (1 bitShift: 27) + 16
]

{ #category : #'instance creation' }
GtsV2SealedOpening class >> input: input work: work failedOpenings: failed totalBudget: budget [
	^ self new setInput: input work: work failedOpenings: failed totalBudget: budget
]

{ #category : #initialization }
GtsV2SealedOpening >> setInput: anInput work: aWork failedOpenings: failed totalBudget: budget [
	input := anInput.
	work := aWork.
	failedOpenings := failed.
	totalBudget := budget.
	keyCache := Dictionary new.
	readerRegistry := 2.
	maxInnerType := 10
]

{ #category : #initialization }
GtsV2SealedOpening >> readerRegistry: version [
	"The registry version of the reader decides the largest sealed_inner_type it assigns: 11, snapshot, is registry version 3 (P8 6.8)."
	readerRegistry := version.
	maxInnerType := version >= 3 ifTrue: [ 11 ] ifFalse: [ 10 ]
]

{ #category : #initialization }
GtsV2SealedOpening >> clearStops: offsets [
	"The offsets of the clear frames at which the fold stops: no keys or sealed frame after one is applied or opened (P8-33)."
	clearStops := offsets
]

{ #category : #opening }
GtsV2SealedOpening >> openSegmentItems: segmentItems header: h0 newer: isNewer [
	"Apply the keys frames of a segment and open its sealed frames (P8 4.3, 7.2). segmentItems holds position -> wire event in item order; h0 is the header identifier. Answers the GtsV2SealedFrame of each keys and sealed frame by position, in order."
	| ordinal stopped |
	stopped := false.
	items := segmentItems.
	headerIdentifier := h0.
	newer := isNewer.
	table := OrderedCollection new.
	resolved := Dictionary new.
	frames := OrderedCollection new.
	under := self sealedUnderEachEntry.
	views := OrderedCollection new.
	ordinal := 0.
	items doWithIndex: [ :item :index | | event envelope thisOrdinal view |
		event := item value.
		envelope := event frame.
		thisOrdinal := ordinal.
		(envelope notNil and: [ envelope isTransparent not and: [ event effectiveIdentifier notNil ] ])
			ifTrue: [ ordinal := ordinal + 1 ]
			ifFalse: [ thisOrdinal := nil ].
		view := GtsV2SealedView
			position: item key
			ordinal: thisOrdinal
			transparent: (envelope notNil and: [ envelope isTransparent ]).
		views add: view.
		envelope ifNotNil: [
			((clearStops ifNil: [ #() ]) includes: event offset) ifTrue: [ stopped := true ].
			(stopped and: [ #(17 18) includes: envelope frameType ])
				ifTrue: [ self stoppedFrame: item ordinal: thisOrdinal ]
				ifFalse: [
					envelope frameType = 17 ifTrue: [ self keysFrame: item at: index ordinal: thisOrdinal ].
					envelope frameType = 18 ifTrue: [
						self sealedFrame: item at: index ordinal: thisOrdinal.
						stopped := frames last isUnsupported.
						self describe: view as: frames last of: event ] ] ] ].
	self judgeMemberIndexes.
	^ frames
]

{ #category : #private }
GtsV2SealedOpening >> stoppedFrame: item ordinal: ordinal [
	"After P8-33 the outer checks still apply. Never resolve a key or charge an opening for this frame."
	| frame event |
	event := item value.
	frame := self newFrameFor: item ordinal: ordinal.
	(self envelopeFindingsOf: frame event: event) ifTrue: [ ^ self ].
	event frame problem ifNotNil: [ :reason | frame malformed: reason. ^ self ].
	frame opaqueReason: (event link = #broken ifTrue: [ 6 ] ifFalse: [ 5 ]).
	event payload state = #damaged ifTrue: [ frame payloadState: #damaged ].
	event payload state = #unchecked ifTrue: [ frame payloadState: { #unchecked. event payload reason } ]
]

{ #category : #'member indexes' }
GtsV2SealedOpening >> describe: view as: frame of: event [
	"What P8-62 needs to know of a sealed frame once its opening has ended."
	view markSealedUnder: (self keyIndexOf: event).
	frame isResolved ifFalse: [ ^ self ].
	view markResolved.
	frame inner innerType = 9 ifTrue: [ view markPackUnits: frame packUnits ].
	frame inner innerType = 10 ifTrue: [ view markMemberFrame: frame memberIndex ]
]

{ #category : #'member indexes' }
GtsV2SealedOpening >> judgeMemberIndexes [
	"P8-62, P8-44 and P8-45 over the segment: a member index that breaks the layout is opaque with malformed, and each failed claim is one index_claim_failed at the position of the frame it names."
	| judge |
	judge := GtsV2SealedMemberJudge judge: views.
	judge broken keysDo: [ :position |
		(frames detect: [ :each | each position = position ]) malformed: 'unordered_or_repeated' ].
	judge claims do: [ :position |
		(frames detect: [ :each | each position = position ]) addClaimFailed ]
]

{ #category : #private }
GtsV2SealedOpening >> keyIndexOf: event [
	"The key_index of a sealed frame, read from its envelope alone (P8 4.3, P8-49)."
	| value |
	value := [ GtsCborReader decode: event frame content encodedBytes ] on: Error do: [ :error | ^ nil ].
	^ (value isArray and: [ value notEmpty and: [ value first isInteger and: [ value first >= 0 ] ] ])
		ifTrue: [ value first ]
]

{ #category : #private }
GtsV2SealedOpening >> sealedUnderEachEntry [
	"For each key index, { first sealed frame position. number of sealed frames under it }."
	| result |
	result := Dictionary new.
	items do: [ :item | | event index |
		event := item value.
		(event frame notNil and: [ event frame frameType = 18 ]) ifTrue: [
			index := self keyIndexOf: event.
			index ifNotNil: [
				result at: index put: (result at: index ifPresent: [ :known | { known first min: item key. known second + 1 } ] ifAbsent: [ { item key. 1 } ]) ] ] ].
	^ result
]

{ #category : #private }
GtsV2SealedOpening >> newFrameFor: item ordinal: ordinal [
	| event |
	event := item value.
	^ frames add: (GtsV2SealedFrame
		position: item key
		offset: event offset
		length: event end - event offset
		frameType: event frame frameType
		ordinal: ordinal)
]

{ #category : #'keys frames' }
GtsV2SealedOpening >> envelopeFindingsOf: frame event: event [
	"The envelope-level judgement of P8-6 and of the content record; answers true when the frame is malformed. The flags are earlier in the bytes than every other field the envelope checks."
	| envelope critical transparent expectedCritical |
	envelope := event frame.
	critical := envelope sealedCritical.
	transparent := envelope sealedTransparentFlag.
	expectedCritical := envelope frameType = 18.
	(critical isNil or: [ transparent isNil ]) ifTrue: [
		envelope problem ifNotNil: [ :reason | frame malformed: reason. ^ true ].
		^ false ].
	(critical ~= expectedCritical or: [ transparent ~= false ]) ifTrue: [
		frame malformed: 'forbidden_combination'.
		^ true ].
	^ false
]

{ #category : #'keys frames' }
GtsV2SealedOpening >> keysFrame: item at: index ordinal: ordinal [
	| event envelope frame counts payload parsed entries recipients entry nextItem key admitted |
	event := item value.
	envelope := event frame.
	frame := self newFrameFor: item ordinal: ordinal.
	(self envelopeFindingsOf: frame event: event) ifTrue: [ ^ self ].
	counts := [ GtsV2SealedTyped keysContent: envelope content ]
		on: GtsV2EnvelopeError do: [ :error | frame malformed: error messageText. ^ self ].
	envelope problem ifNotNil: [ :reason | frame malformed: reason. ^ self ].
	(event link = #broken or: [ event payload state ~= #verified ]) ifTrue: [ ^ self ].
	envelope payload sealedStorageTag = 1 ifFalse: [ frame malformed: 'forbidden_combination'. ^ self ].
	counts first + counts second >= 1 ifFalse: [ frame malformed: 'out_of_range'. ^ self ].
	payload := event payload decoded.
	parsed := [ GtsV2SealedTyped keysPayload: payload newer: newer ]
		on: GtsV2EnvelopeError do: [ :error | frame malformed: error messageText. ^ self ].
	entries := parsed first.
	recipients := parsed second.
	(counts first = entries size and: [ counts second = recipients size ])
		ifFalse: [ frame malformed: 'inconsistent_counts'. ^ self ].
	(entries anySatisfy: [ :each | each third size > self class maxKeyContext ])
		ifTrue: [ frame malformed: 'wrong_length'. ^ self ].
	(self keyIdsRepeat: entries) ifTrue: [ frame malformed: 'unordered_or_repeated'. ^ self ].
	nextItem := self nextNonTransparentItemAfter: index.
	(entries size ~= 1
		or: [ (nextItem isNil or: [ nextItem value frame isNil or: [ nextItem value frame frameType ~= 18 ] ])
		or: [ (self keyIndexOf: nextItem value) ~= table size
		or: [ self sealedFrameBefore: item key hasKeyIndex: table size ] ] ])
		ifTrue: [ frame malformed: 'unordered_or_repeated'. ^ self ].
	key := entries first.
	table add: { key first. key second. key third. OrderedCollection new }.
	frame markApplied.
	admitted := table last fourth.
	self admitRecipients: recipients of: frame into: admitted key: key first at: item key
]

{ #category : #'keys frames' }
GtsV2SealedOpening >> keyIdsRepeat: entries [
	| seen |
	seen := Set new.
	table do: [ :each | seen add: each first ].
	entries do: [ :each |
		(seen includes: each first) ifTrue: [ ^ true ].
		seen add: each first ].
	^ false
]

{ #category : #'keys frames' }
GtsV2SealedOpening >> nextNonTransparentItemAfter: index [
	index + 1 to: items size do: [ :at | | event |
		event := (items at: at) value.
		(event frame notNil and: [ event frame isTransparent ]) ifFalse: [ ^ items at: at ] ].
	^ nil
]

{ #category : #'keys frames' }
GtsV2SealedOpening >> sealedFrameBefore: position hasKeyIndex: keyIndex [
	"P8-49 first use, judged on the envelope: a sealed frame earlier in the segment whose key_index names the entry."
	items do: [ :item |
		item key >= position ifTrue: [ ^ false ].
		(item value frame notNil and: [ item value frame frameType = 18 and: [ (self keyIndexOf: item value) = keyIndex ] ])
			ifTrue: [ ^ true ] ].
	^ false
]

{ #category : #'keys frames' }
GtsV2SealedOpening >> admitRecipients: recipients of: frame into: admitted key: keyId at: position [
	"The rules of one recipient entry (P8 9.3, in the order P8-48, P8-49, P8-49 first use, P8-57); a refused entry costs only itself."
	| previous |
	recipients do: [ :each | | pair targetIndex |
		each first = 1 ifTrue: [
			pair := each second, each third.
			(each fourth size = 1120 and: [ each fifth size = 48 ])
				ifFalse: [ frame add: 7 reason: (GtsV2SealedFinding reasonCodeOf: 'wrong_length') ]
				ifTrue: [
					targetIndex := table indexOf: (table detect: [ :entry | entry first = each third ] ifNone: [ nil ]).
					targetIndex = 0
						ifTrue: [ frame add: 7 reason: (GtsV2SealedFinding reasonCodeOf: 'out_of_range') ]
						ifFalse: [
							((under at: targetIndex - 1 ifAbsent: [ nil ]) ifNotNil: [ :first | first first < position ] ifNil: [ false ])
								ifTrue: [ frame add: 7 reason: (GtsV2SealedFinding reasonCodeOf: 'unordered_or_repeated') ]
								ifFalse: [
									(previous notNil and: [ self bytes: pair isNotAbove: previous ])
										ifTrue: [ frame add: 7 reason: (GtsV2SealedFinding reasonCodeOf: 'unordered_or_repeated') ]
										ifFalse: [ admitted add: each ] ] ] ].
			previous := pair ] ]
]

{ #category : #'keys frames' }
GtsV2SealedOpening >> bytes: left isNotAbove: right [
	"True when left is equal to or below right in bytewise order."
	^ left = right or: [ GtsCborWriter encodedByteKey: left isLessThan: right ]
]

{ #category : #'sealed frames' }
GtsV2SealedOpening >> outerPayloadOf: event [
	"The payload state of a sealed frame after step 1 of P8 7.2: the container's check over the stored bytes, whatever the storage field says. Answers #verified, #damaged or { #unchecked. reason name }."
	| result payload bytes |
	result := event payload.
	payload := event frame payload.
	(result state = #unchecked and: [ #('stored_size' 'decoded_size' 'total_decoded') includes: result reason ])
		ifTrue: [ ^ { #unchecked. result reason } ].
	payload sealedStorageTag = 1 ifTrue: [
		^ result state = #unchecked ifTrue: [ { #unchecked. result reason } ] ifFalse: [ result state ] ].
	bytes := payload sealedStoredBytes.
	(bytes isNil or: [ payload sealedDecodedLength isNil or: [ payload sealedDigest isNil ] ]) ifTrue: [ ^ #damaged ].
	bytes size = payload sealedDecodedLength ifFalse: [ ^ #damaged ].
	^ (GtsBlake3 deriveWith: 'gts2 payload' bytes: bytes) = payload sealedDigest
		ifTrue: [ #verified ]
		ifFalse: [ #damaged ]
]

{ #category : #'sealed frames' }
GtsV2SealedOpening >> sealedFrame: item at: index ordinal: ordinal [
	"The procedure of P8 7.2 for one sealed frame."
	| event envelope frame outer content storageTag ciphertext keyIndex key entry associated derived plain |
	event := item value.
	envelope := event frame.
	frame := self newFrameFor: item ordinal: ordinal.
	(self envelopeFindingsOf: frame event: event) ifTrue: [ ^ self ].
	envelope problem ifNotNil: [ :reason | frame malformed: reason. ^ self ].
	"Step 1: the link and the payload check, which need no key."
	event link = #broken ifTrue: [ frame opaqueReason: 6. ^ self ].
	outer := self outerPayloadOf: event.
	outer == #damaged ifTrue: [ frame payloadState: #damaged. frame opaqueReason: 1. ^ self ].
	outer isSymbol ifFalse: [
		frame payloadState: { #unchecked. 2 }.
		frame opaqueReason: 7.
		^ self ].
	"Step 2: the clear content, P8-19 to P8-22 in order."
	content := [ GtsV2SealedTyped sealedContent: envelope content ]
		on: GtsV2EnvelopeError do: [ :error | frame malformed: error messageText. ^ self ].
	storageTag := envelope payload sealedStorageTag.
	storageTag = 1 ifFalse: [ frame malformed: 'forbidden_combination'. ^ self ].
	keyIndex := content first.
	keyIndex < table size ifFalse: [ frame malformed: 'out_of_range'. ^ self ].
	content second = ordinal ifFalse: [ frame malformed: 'sealed_ordinal'. ^ self ].
	ciphertext := envelope payload sealedStoredBytes.
	(ciphertext size between: 17 and: self class maxSealedPayload) ifFalse: [ frame malformed: 'out_of_range'. ^ self ].
	"Step 3: the segment key."
	key := self segmentKeyOf: keyIndex.
	key ifNil: [ frame opaqueReason: 9. ^ self ].
	"Step 4: the count of failed openings."
	(failedOpenings at: key ifAbsent: [ 0 ]) >= self class maxFailedOpenings ifTrue: [
		frame add: 20 reason: (GtsV2SealedFinding reasonCodeOf: 'failed_openings') count: self class maxFailedOpenings.
		frame opaqueReason: 7.
		^ self ].
	"Step 5: derive."
	entry := table at: keyIndex + 1.
	derived := self deriveKeysFrom: key.
	associated := GtsCborWriter encode: { headerIdentifier. entry first. entry third. keyIndex. content second }.
	"Step 6: debit before decryption."
	work
		debit: GtsV2WorkBudget cryptographicResource
		stage: 2
		item: 'sealed_opening'
		units: 8 + (GtsV2WorkBudget blocks: ciphertext size).
	plain := GtsV2AesGcmSiv decrypt: ciphertext key: derived first nonce: (content third copyFrom: 1 to: 12) additionalData: associated.
	plain ifNil: [
		failedOpenings at: key put: (failedOpenings at: key ifAbsent: [ 0 ]) + 1.
		frame add: 52 reason: (GtsV2SealedFinding reasonCodeOf: 'aead').
		frame payloadState: #damaged.
		frame opaqueReason: 1.
		^ self ].
	"Step 7: the commitment, over every byte of sv."
	(GtsV2SealedHash hmacSha256Key: derived second message: associated, plain) = content third ifFalse: [
		failedOpenings at: key put: (failedOpenings at: key ifAbsent: [ 0 ]) + 1.
		frame add: 52 reason: (GtsV2SealedFinding reasonCodeOf: 'commitment').
		frame payloadState: #damaged.
		frame opaqueReason: 1.
		^ self ].
	self openInner: plain of: frame keyIndex: keyIndex registry: event segmentRegistry
]

{ #category : #'sealed frames' }
GtsV2SealedOpening >> deriveKeysFrom: segmentKey [
	"K_aead and K_commit (P8 5): HKDF-SHA-256 with the salt 0^32 and the info E([cipher, purpose])."
	^ keyCache at: segmentKey ifAbsentPut: [ | pseudoRandomKey |
		pseudoRandomKey := GtsV2SealedHash hkdfExtractSalt: (ByteArray new: 32) input: segmentKey.
		{ GtsV2SealedHash hkdfExpand: pseudoRandomKey info: #[16r82 1 1] length: 32.
		GtsV2SealedHash hkdfExpand: pseudoRandomKey info: #[16r82 1 2] length: 32 } ]
]

{ #category : #'key resolution' }
GtsV2SealedOpening >> segmentKeyOf: keyIndex [
	"The segment key of a key entry, resolved once for the read (P8 9.4); nil when there is none."
	^ resolved at: keyIndex ifAbsent: [ | key |
		key := self resolve: keyIndex.
		resolved at: keyIndex put: key.
		key ]
]

{ #category : #'key resolution' }
GtsV2SealedOpening >> resolve: keyIndex [
	| entry first candidates failures firstFrame |
	entry := table at: keyIndex + 1.
	first := under at: keyIndex.
	firstFrame := frames detect: [ :each | each position = first first ] ifNone: [ nil ].
	candidates := OrderedCollection new.
	failures := 0.
	entry second = 1 ifTrue: [
		input segmentKeys at: entry first ifPresent: [ :segmentKey | candidates add: segmentKey ].
		entry fourth do: [ :recipient | | seed |
			seed := input recipientSeeds at: { recipient first. recipient second } ifAbsent: [ nil ].
			seed ifNotNil: [ | unwrapped |
				work
					debit: GtsV2WorkBudget cryptographicResource
					stage: 1
					item: 'unwrap'
					units: 32 + (GtsV2WorkBudget blocks: recipient fifth size).
				unwrapped := GtsV2HpkeBase
					openEncapsulation: recipient fourth
					ciphertext: recipient fifth
					seed: seed
					info: (GtsCborWriter encode: { headerIdentifier. recipient first. recipient second. entry first }).
				unwrapped ifNil: [ failures := failures + 1 ] ifNotNil: [ candidates add: unwrapped ] ] ] ].
	firstFrame := self frameFindingsAt: first first.
	failures timesRepeat: [ firstFrame addAtPosition: 50 count: nil ].
	candidates asSet size > 1 ifTrue: [ firstFrame addAtPosition: 51 count: nil. ^ nil ].
	candidates isEmpty ifTrue: [ firstFrame addAtPosition: 49 count: first second. ^ nil ].
	^ candidates first
]

{ #category : #'key resolution' }
GtsV2SealedOpening >> frameFindingsAt: position [
	"The result frame at a position; the first sealed frame under an entry is among the frames being built."
	^ frames detect: [ :each | each position = position ]
]

{ #category : #'inner frame' }
GtsV2SealedOpening >> damaged: frame reason: name [
	frame add: 13 reason: (GtsV2SealedFinding reasonCodeOf: name).
	frame payloadState: #damaged.
	frame opaqueReason: 1
]

{ #category : #'inner frame' }
GtsV2SealedOpening >> zstdHeaderFor: decodedLength [
	"The generated header of P1 3.5 for a frame of the given decoded length."
	| prefix width length suffix |
	prefix := #[40 181 47 253].
	length := decodedLength.
	length < 256
		ifTrue: [ prefix := prefix, #[32]. width := 1 ]
		ifFalse: [
			length <= 65791
				ifTrue: [ prefix := prefix, #[96]. width := 2. length := length - 256 ]
				ifFalse: [ prefix := prefix, #[160]. width := 4 ] ].
	suffix := ByteArray new: width.
	1 to: width do: [ :index | suffix at: index put: ((length bitShift: (1 - index) * 8) bitAnd: 255) ].
	^ prefix, suffix
]

{ #category : #'inner frame' }
GtsV2SealedOpening >> openInner: plain of: frame keyIndex: keyIndex registry: segmentRegistry [
	"Steps 8 to 10 of P8 7.2 on the padded plaintext P of a sealed frame that the cipher and the commitment accepted, with the nesting bound of its two roots (P8 7.2 DEPTH). The registry is the registry version that the segment declares."
	| record padding length refusal decoded header |
	record := [ [ GtsV2SealedInnerRecord parse: plain newer: newer maxType: maxInnerType ]
		on: GtsV2EnvelopeError do: [ :error | frame malformed: error messageText. ^ self ] ]
		on: GtsV2FramingError do: [ :error |
			error messageText = 'nesting_depth' ifFalse: [ error pass ].
			self refuseDepth: frame.
			^ self ].
	padding := plain copyFrom: record itemLength + 1 to: plain size.
	(padding size = ((GtsV2SealedTyped padme: record itemLength) - record itemLength)
		and: [ padding allSatisfy: [ :byte | byte = 0 ] ])
		ifFalse: [ frame malformed: 'padding'. ^ self ].
	(record storageTag = 2 and: [ record decodedLength = 0 ])
		ifTrue: [ frame malformed: 'forbidden_combination'. ^ self ].
	(record type = 8 and: [ record decodedLength ~= 0 ])
		ifTrue: [ frame malformed: 'out_of_range'. ^ self ].
	"Step 9: the payload check of P1 5.4, steps 1 to 7, on the inner values."
	length := record decodedLength.
	refusal := totalBudget admitDecoded: length.
	refusal ifNotNil: [
		frame add: 20 reason: (GtsV2SealedFinding reasonCodeOf: refusal reason) count: refusal count.
		frame payloadState: { #unchecked. 2 }.
		frame opaqueReason: 7.
		^ self ].
	(record storageTag > 2 or: [ record storageTag = 2 and: [ record codec ~= 1 ] ]) ifTrue: [
		frame add: 5 reason: (GtsV2SealedFinding reasonCodeOf: 'unknown_codec').
		frame payloadState: { #unchecked. 1 }.
		frame opaqueReason: 8.
		^ self ].
	record storageTag = 2
		ifTrue: [
			header := self zstdHeaderFor: length.
			(record payload size >= header size and: [ (record payload copyFrom: 1 to: header size) = header ]) ifFalse: [
				frame add: 7 reason: (GtsV2SealedFinding reasonCodeOf: 'codec_constraint').
				frame payloadState: #damaged.
				frame opaqueReason: 2.
				^ self ].
			decoded := GtsZstd decompressSingleFrame: record payload expectedSize: length.
			decoded ifNil: [ self damaged: frame reason: 'decode_failed'. ^ self ] ]
		ifFalse: [
			record payload size = length ifFalse: [ self damaged: frame reason: 'decoded_length'. ^ self ].
			decoded := record payload ].
	(GtsBlake3 deriveWith: 'gts2 payload' bytes: decoded) = record digest
		ifFalse: [ self damaged: frame reason: 'payload_digest'. ^ self ].
	(self endsForDepth: record decoded: decoded of: frame registry: segmentRegistry) ifTrue: [ ^ self ].
	frame inner: (GtsV2SealedInner record: record payload: decoded).
	self foldInner: record decoded: decoded of: frame keyIndex: keyIndex registry: segmentRegistry
]

{ #category : #'inner frame' }
GtsV2SealedOpening >> endsForDepth: record decoded: decoded of: frame registry: segmentRegistry [
	"The decoded inner payload of every inner type whose payload is CBOR is a root of its own (P8 7.2 DEPTH, P1 6.3a). Answers true when it holds an item at depth NESTING_LIMIT + 1 and so ends the opening: a failure of the inner type's grammar that the bytes before that item decide stands as the frame's malformed_value (P1 6.3a, shallow findings); otherwise the frame is refused for its depth. An external has no payload, and the payload of an inner type above the registry of the reader is not interpreted."
	| refusal failure frameType |
	"Terms, bindings and suppression are judged as their clear frame by the typed fold of the reader, which applies the bound there (GtsV2SealedReader). An external has no payload, and the payload of an inner type above the registry of the reader is not interpreted. A snapshot payload is judged by the grammar of a clear snapshot frame."
	(#(1 6 7 8) includes: record type) ifTrue: [ ^ false ].
	record type > maxInnerType ifTrue: [ ^ false ].
	refusal := GtsV2CborWalker positionOfFirstItemDeeperThan: GtsV2CborWalker nestingLimit in: decoded.
	refusal ifNil: [ ^ false ].
	"A row order of a newer registry version is unsupported before the payload (P3 1.4, step 1): foldRows judges it."
	((record type between: 2 and: 4) and: [ newer and: [
		([ ((self contentFieldOf: record) fields: 2) next uint ] on: GtsV2EnvelopeError do: [ :error | 1 ]) > 2 ] ])
		ifTrue: [ ^ false ].
	frameType := record type = 11
		ifTrue: [ 19 ]
		ifFalse: [ GtsV2SealedInnerRecord frameTypeOf: record type ].
	failure := record type = 10
		ifTrue: [
			[ [ GtsV2SealedMembers entriesOf: decoded content: record content ordinal: frame ordinal refusedAt: refusal. nil ]
				on: GtsV2EnvelopeError do: [ :error | error messageText ] ]
				on: GtsV2FramingError do: [ :error | nil ] ]
		ifFalse: [
			frameType ifNotNil: [
				GtsV2WireEvent
					typedFailureOfType: frameType
					content: (self contentFieldOf: record)
					in: decoded
					before: refusal
					registry: segmentRegistry
					reader: readerRegistry ] ].
	failure ifNil: [ self refuseDepth: frame. ^ true ].
	frame inner: (GtsV2SealedInner record: record payload: decoded).
	frame malformed: failure.
	^ true
]

{ #category : #'inner frame' }
GtsV2SealedOpening >> refuseDepth: frame [
	"An item at depth NESTING_LIMIT + 1 in the sealed inner record or the decoded inner payload, found after steps 6 and 7 accepted the frame (P8 7.2 DEPTH): the frame is opaque with exceeds_capacity, its payload unchecked, and no failed opening is counted."
	frame add: 20 reason: (GtsV2SealedFinding reasonCodeOf: 'nesting_depth') count: GtsV2CborWalker nestingLimit + 1.
	frame payloadState: { #unchecked. 2 }.
	frame opaqueReason: 7
]

{ #category : #'sealed frames' }
GtsV2SealedOpening >> foldInner: record decoded: decoded of: frame keyIndex: keyIndex registry: segmentRegistry [
	"Step 10 of P8 7.2. A pack, the rows frames and a sealed member index are judged here by P4-21 and P4-22, the rows rules of P3 and P8-43; an inner type above the registry of the reader is critical and unsupported (P8-33). The other inner types are judged as the clear frame of the same type by the typed fold of the reader (GtsV2SealedReader)."
	record type > maxInnerType ifTrue: [ ^ frame markUnsupported ].
	record type = 9 ifTrue: [ ^ self foldPack: record decoded: decoded of: frame ].
	record type = 10 ifTrue: [ ^ self foldMembers: record decoded: decoded of: frame keyIndex: keyIndex ].
	(record type between: 2 and: 5) ifTrue: [ ^ self foldRows: record decoded: decoded of: frame registry: segmentRegistry ]
]

{ #category : #'sealed frames' }
GtsV2SealedOpening >> contentFieldOf: record [
	^ GtsV2Field walker: (GtsV2CborWalker on: record content) from: 1 to: record content size + 1
]

{ #category : #'sealed frames' }
GtsV2SealedOpening >> foldRows: record decoded: decoded of: frame registry: segmentRegistry [
	"The grammar of a rows frame as a clear frame of the same type has it, in a segment of the registry version. A value of the order above those registered is unsupported when the segment declares a newer registry (P2 values against registry versions); so is a graph tag of a later version (P1 section 2.7)."
	| content |
	content := self contentFieldOf: record.
	(record type ~= 5 and: [ newer ]) ifTrue: [
		([ (content fields: 2) next uint ] on: GtsV2EnvelopeError do: [ :error | 0 ]) > 2
			ifTrue: [ ^ frame markUnsupported ] ].
	[ [ [ GtsV2RdfRows
			decodeType: record type
			content: content
			bytes: decoded
			refusedAt: nil
			registry: segmentRegistry
			reader: readerRegistry ]
		on: GtsV2FramingError do: [ :error | GtsV2EnvelopeError signal: 'wrong_length' ] ]
		on: GtsV2EnvelopeError do: [ :error | frame malformed: error messageText ] ]
		on: GtsV2UnknownContentCode do: [ :unknown | frame markUnsupported ]
]

{ #category : #'sealed frames' }
GtsV2SealedOpening >> foldPack: record decoded: decoded of: frame [
	"A pack by P4-21 and P4-22; the members of a pack that passes are counted for P8-62. The digests of the members and the declarations are judged with the typed fold."
	| pack units |
	pack := [ [ GtsV2Pack read: (self contentFieldOf: record) bytes: decoded ]
		on: GtsV2FramingError do: [ :error | GtsV2EnvelopeError signal: 'wrong_length' ] ]
		on: GtsV2EnvelopeError do: [ :error | frame malformed: error messageText. ^ self ].
	units := Dictionary new.
	pack membersDo: [ :type :content :start :size :index |
		type <= 9 ifTrue: [ units at: index put: (GtsV2RdfColumns body: content list next size: 32) ] ].
	frame packUnits: units
]

{ #category : #'sealed frames' }
GtsV2SealedOpening >> foldMembers: record decoded: decoded of: frame keyIndex: keyIndex [
	| parsed |
	parsed := [ GtsV2SealedMembers entriesOf: decoded content: record content ordinal: frame ordinal ]
		on: GtsV2EnvelopeError do: [ :error | frame malformed: error messageText. ^ self ].
	frame memberIndex: (GtsV2SealedMemberIndex
		position: frame position
		ordinal: frame ordinal
		keyIndex: keyIndex
		first: parsed first
		entries: parsed second)
]
