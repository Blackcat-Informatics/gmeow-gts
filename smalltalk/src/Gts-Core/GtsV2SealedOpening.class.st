"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedOpening,
	#superclass : #Object,
	#instVars : [ 'input', 'work', 'failedOpenings', 'totalBudget', 'headerIdentifier', 'registry', 'reader', 'items', 'table', 'under', 'resolved', 'frames', 'keyCache', 'views', 'nextOrdinal' ],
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
	reader := 2
]

{ #category : #initialization }
GtsV2SealedOpening >> readerRegistry: version [
	"The registry version that the reader implements."
	reader := version
]

{ #category : #initialization }
GtsV2SealedOpening >> items: segmentItems header: h0 registry: version [
	"The items of the segment to open, position -> wire event in item order from position 1; h0 is the header identifier and version the registry version of the segment."
	items := segmentItems.
	headerIdentifier := h0.
	registry := version.
	table := OrderedCollection new.
	resolved := Dictionary new.
	frames := OrderedCollection new.
	under := self sealedUnderEachEntry.
	views := OrderedCollection new.
	nextOrdinal := 0
]

{ #category : #testing }
GtsV2SealedOpening >> holdsSealing [
	"Whether the segment holds a keys or a sealed frame."
	^ items anySatisfy: [ :item |
		item value frame notNil and: [ #(17 18) includes: item value frame frameType ] ]
]

{ #category : #accessing }
GtsV2SealedOpening >> frames [
	"The GtsV2SealedFrame of each keys and sealed frame taken so far, in item order."
	^ frames
]

{ #category : #opening }
GtsV2SealedOpening >> openItemAt: index stopped: stopped [
	"Take the next item of the segment: apply a keys frame or open a sealed frame (P8 4.3, 7.2), unless an earlier frame has stopped the fold. Answers its GtsV2SealedFrame, or nil for another item. Every item is taken once, in item order."
	| item event envelope ordinal view |
	item := items at: index.
	event := item value.
	envelope := event frame.
	(envelope notNil and: [ envelope isTransparent not and: [ event effectiveIdentifier notNil ] ]) ifTrue: [
		ordinal := nextOrdinal.
		nextOrdinal := nextOrdinal + 1 ].
	view := GtsV2SealedView
		position: item key
		ordinal: ordinal
		transparent: (envelope notNil and: [ envelope isTransparent ]).
	views add: view.
	(envelope notNil and: [ #(17 18) includes: envelope frameType ]) ifFalse: [ ^ nil ].
	stopped
		ifTrue: [ self stoppedFrame: item ordinal: ordinal ]
		ifFalse: [
			envelope frameType = 17
				ifTrue: [ self keysFrame: item at: index ordinal: ordinal ]
				ifFalse: [ self sealedFrame: item at: index ordinal: ordinal ] ].
	envelope frameType = 18 ifTrue: [ self describe: view as: frames last of: event ].
	^ frames last
]

{ #category : #private }
GtsV2SealedOpening >> stoppedFrame: item ordinal: ordinal [
	"A keys or sealed frame after the frame that stops the fold (P7 3.3, R11): the checks of its envelope, link and payload stand, and no rule of P8 is judged on it, no entry applied, no key resolved and no opening counted or charged."
	| frame event |
	event := item value.
	frame := self newFrameFor: item ordinal: ordinal.
	(self isMalformed: frame event: event) ifTrue: [ ^ self ].
	frame opaqueReason: (event link = #broken ifTrue: [ 6 ] ifFalse: [ 5 ])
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
GtsV2SealedOpening >> judgeMemberIndexesComparing: comparesClaims [
	"P8-62, P8-44 and P8-45 over the segment: a member index that breaks the layout is opaque with malformed, and each failed claim is one index_claim_failed at the position of the frame it names. A read with the access forward compares no claim of a member index (P7 3.7, R19)."
	| judge |
	judge := GtsV2SealedMemberJudge judge: views.
	judge broken keysDo: [ :position |
		(frames detect: [ :each | each position = position ]) malformed: 'unordered_or_repeated' ].
	comparesClaims ifTrue: [ judge claims do: [ :position |
		(frames detect: [ :each | each position = position ]) addClaimFailed ] ]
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
	"A frame with the state that the payload check of its container gives it."
	| event frame |
	event := item value.
	frame := GtsV2SealedFrame
		position: item key
		offset: event offset
		length: event end - event offset
		frameType: event frame frameType
		ordinal: ordinal.
	event payload state = #damaged ifTrue: [ frame payloadState: #damaged ].
	event payload state = #unchecked ifTrue: [
		frame payloadState: { #unchecked. (event payload reason = 'unknown_codec' ifTrue: [ 1 ] ifFalse: [ 2 ]) } ].
	^ frames add: frame
]

{ #category : #private }
GtsV2SealedOpening >> isMalformed: frame event: event [
	"The field rules of the envelope (P1 3.1), which a reader judges for the frame types of P8-6 as for every type that it holds. The link and payload checks stand beside the violation."
	event frame problem ifNil: [ ^ false ].
	frame envelopeMalformed: event frame problem.
	^ true
]

{ #category : #'keys frames' }
GtsV2SealedOpening >> keysFrame: item at: index ordinal: ordinal [
	| event envelope frame counts payload parsed entries recipients entry nextItem key admitted |
	event := item value.
	envelope := event frame.
	frame := self newFrameFor: item ordinal: ordinal.
	(self isMalformed: frame event: event) ifTrue: [ ^ self ].
	counts := GtsV2SealedTyped keysContent: envelope content.
	(event link = #broken or: [ event payload state ~= #verified ]) ifTrue: [ ^ self ].
	envelope payload sealedStorageTag = 1 ifFalse: [ frame malformed: 'forbidden_combination'. ^ self ].
	counts first + counts second >= 1 ifFalse: [ frame malformed: 'out_of_range'. ^ self ].
	payload := event payload decoded.
	parsed := [ GtsV2SealedTyped keysPayload: payload newer: registry > reader ]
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
	"The rules of one recipient entry (P8 9.3, in the order P8-48, P8-49, P8-49 first use, P8-57); a refused entry costs only itself. No rule is judged on an entry whose suite the reader does not hold, and that entry still is the entry before for P8-57 (P8-59)."
	| previous |
	recipients do: [ :each | | pair targetIndex |
		pair := each second, each third.
		each first = 1 ifTrue: [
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
										ifFalse: [ admitted add: each ] ] ] ] ].
		previous := pair ]
]

{ #category : #'keys frames' }
GtsV2SealedOpening >> bytes: left isNotAbove: right [
	"True when left is equal to or below right in bytewise order."
	^ left = right or: [ GtsCborWriter encodedByteKey: left isLessThan: right ]
]

{ #category : #'sealed frames' }
GtsV2SealedOpening >> sealedFrame: item at: index ordinal: ordinal [
	"The procedure of P8 7.2 for one sealed frame."
	| event envelope frame content storageTag ciphertext keyIndex key entry associated derived plain |
	event := item value.
	envelope := event frame.
	frame := self newFrameFor: item ordinal: ordinal.
	(self isMalformed: frame event: event) ifTrue: [ ^ self ].
	"Step 1: the link and the payload check, which need no key."
	event link = #broken ifTrue: [ frame opaqueReason: 6. ^ self ].
	event payload state = #damaged ifTrue: [ frame opaqueReason: 1. ^ self ].
	event payload state = #unchecked ifTrue: [ frame opaqueReason: 7. ^ self ].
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
	self openInner: plain of: frame event: event keyIndex: keyIndex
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
GtsV2SealedOpening >> openInner: plain of: frame event: event keyIndex: keyIndex [
	"Steps 8 to 10 of P8 7.2 on the padded plaintext P of a sealed frame that the cipher and the commitment accepted."
	| record padding length refusal decoded header |
	record := [ [ GtsV2SealedInnerRecord parse: plain registry: registry reader: reader refusedAt: (self depthRefusalIn: plain) ]
		on: GtsV2FramingError do: [ :error | ^ self tooDeep: frame ] ]
		on: GtsV2EnvelopeError do: [ :error | frame malformed: error messageText. ^ self ].
	padding := plain copyFrom: record itemLength + 1 to: plain size.
	(padding size = ((GtsV2SealedTyped padme: record itemLength) - record itemLength)
		and: [ padding allSatisfy: [ :byte | byte = 0 ] ])
		ifFalse: [ frame malformed: 'padding'. ^ self ].
	(record envelopeProblemFor: reader) ifNotNil: [ :reason | frame malformed: reason. ^ self ].
	"Step 9: the payload check of P1 5.4, steps 1 to 7, on the inner values."
	length := record decodedLength.
	refusal := totalBudget admitDecoded: length.
	refusal ifNotNil: [
		frame add: 20 reason: (GtsV2SealedFinding reasonCodeOf: refusal reason) count: refusal count.
		frame payloadState: { #unchecked. 2 }.
		frame opaqueReason: 7.
		^ self ].
	(record storageTag > 2 or: [ record storageTag = 2 and: [ record codec ~= 1 ] ]) ifTrue: [
		frame addUnknownCodec: (record storageTag > 2 ifTrue: [ record storageTag ] ifFalse: [ record codec ]).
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
	"The inner frame stands once steps 8 and 9 have passed (P8 6.7), so a terms frame refused for its depth reserves its ids (P3 2.1)."
	frame inner: (GtsV2SealedInner record: record payload: decoded).
	(self isTooDeep: decoded record: record event: event) ifTrue: [ ^ self tooDeep: frame ].
	self foldInner: record decoded: decoded of: frame event: event keyIndex: keyIndex
]

{ #category : #'inner frame' }
GtsV2SealedOpening >> depthRefusalIn: root [
	"The one-based position of the first item of a root above the depth that a reader of registry version 3 or later admits (P8 7.2, DEPTH), or nil."
	^ reader >= 3 ifTrue: [ GtsV2CborWalker positionOfFirstItemDeeperThan: GtsV2CborWalker nestingLimit in: root ]
]

{ #category : #'inner frame' }
GtsV2SealedOpening >> tooDeep: frame [
	"P8 7.2, DEPTH: a refusal for depth is no failed opening."
	frame add: 20 reason: (GtsV2SealedFinding reasonCodeOf: 'nesting_depth') count: GtsV2CborWalker nestingLimit + 1.
	frame payloadState: { #unchecked. 2 }.
	frame opaqueReason: 7
]

{ #category : #'inner frame' }
GtsV2SealedOpening >> isTooDeep: decoded record: record event: event [
	"Whether the decoded inner payload is refused for its depth: as for a clear frame, a failure of the typed grammar that the bytes before the refused item decide stands without a refusal. The grammar of a member index is shallower than the bound."
	| position clear |
	(record type = 10 or: [ record type > (GtsV2SealedInnerRecord lastTypeFor: reader) ]) ifTrue: [ ^ false ].
	position := self depthRefusalIn: decoded.
	position ifNil: [ ^ false ].
	clear := self clearEventOf: record decoded: decoded for: event.
	^ clear hasTypedPayload and: [ (clear typedFailureIn: decoded before: position reader: reader) isNil ]
]

{ #category : #'inner frame' }
GtsV2SealedOpening >> clearEventOf: record decoded: decoded for: event [
	"The clear frame that the inner frame of a sealed frame stands for (P8 6.7), a snapshot frame for the inner type of that label (P8-66)."
	| type |
	type := record type = 11 ifTrue: [ 19 ] ifFalse: [ GtsV2SealedInnerRecord frameTypeOf: record type ].
	^ event sealedInnerFrame: (event frame sealedInnerType: type content: record content critical: true) decoded: decoded
]

{ #category : #'sealed frames' }
GtsV2SealedOpening >> foldInner: record decoded: decoded of: frame event: event keyIndex: keyIndex [
	"Step 10 of P8 7.2 for the inner types that are no frame types: a member index by P8-43 and a snapshot by P8-66. An inner type above the registry of the reader is critical and unsupported (P8-33). The other inner types are judged as the clear frame of the same type by the typed fold of the reader (GtsV2SealedReader), and the members of a pack are counted here for P8-62."
	record type > (GtsV2SealedInnerRecord lastTypeFor: reader) ifTrue: [ ^ frame markUnsupported ].
	record type = 9 ifTrue: [ ^ self countPack: record decoded: decoded of: frame ].
	record type = 10 ifTrue: [ ^ self foldMembers: record decoded: decoded of: frame keyIndex: keyIndex ].
	record type = 11 ifTrue: [
		((self clearEventOf: record decoded: decoded for: event) typedOutcomeIn: decoded before: nil reader: reader)
			ifNotNil: [ :reason | reason == #unknown ifTrue: [ frame markUnsupported ] ifFalse: [ frame malformed: reason ] ] ]
]

{ #category : #'sealed frames' }
GtsV2SealedOpening >> countPack: record decoded: decoded of: frame [
	"The chunk and blob members of a pack that P4-21 and P4-22 admit; a pack that they refuse has none."
	| pack units content |
	content := GtsV2Field walker: (GtsV2CborWalker on: record content) from: 1 to: record content size + 1.
	pack := [ GtsV2Pack read: content bytes: decoded ]
		on: GtsV2EnvelopeError , GtsV2FramingError do: [ :error | ^ self ].
	units := Dictionary new.
	pack membersDo: [ :type :fields :start :size :index |
		type <= 9 ifTrue: [ units at: index put: (GtsV2RdfColumns body: fields list next size: 32) ] ].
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
