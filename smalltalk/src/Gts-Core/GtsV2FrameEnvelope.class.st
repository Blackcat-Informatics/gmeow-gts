"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2FrameEnvelope,
	#superclass : #Object,
	#instVars : [ 'frameType', 'problem', 'identityStart', 'identityEnd', 'critical', 'transparent', 'storedIdentifier', 'payload', 'content', 'signatureRecords', 'heldRegistry', 'referenceFault' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2FrameEnvelope class >> read: item registry: registry [
	^ self read: item registry: registry reader: 1
]

{ #category : #'instance creation' }
GtsV2FrameEnvelope class >> read: item registry: registry reader: reader [
	^ self new read: item registry: registry reader: reader
]

{ #category : #accessing }
GtsV2FrameEnvelope >> frameType [
	^ frameType
]

{ #category : #accessing }
GtsV2FrameEnvelope >> problem [
	^ problem
]

{ #category : #accessing }
GtsV2FrameEnvelope >> storedIdentifier [
	^ storedIdentifier
]

{ #category : #accessing }
GtsV2FrameEnvelope >> payload [
	^ payload
]

{ #category : #accessing }
GtsV2FrameEnvelope >> content [
	^ content
]

{ #category : #accessing }
GtsV2FrameEnvelope >> signatureRecords [
	^ signatureRecords
]

{ #category : #testing }
GtsV2FrameEnvelope >> isTransparent [
	^ transparent = true
]

{ #category : #testing }
GtsV2FrameEnvelope >> hasUnknownCriticalType [
	^ self hasUnknownType and: [ critical ]
]

{ #category : #testing }
GtsV2FrameEnvelope >> hasUnknownType [
	^ self isRegistry3Metadata not and: [ frameType notNil and: [ frameType > 16 and: [ critical notNil and: [ transparent notNil ] ] ] ]
]

{ #category : #hashing }
GtsV2FrameEnvelope >> identifierOn: bytes predecessor: predecessor [
	identityEnd ifNil: [ ^ nil ].
	^ GtsBlake3
		deriveWith: 'gts2 frame'
		prefix: #[135 88 32], predecessor
		bytes: bytes
		from: identityStart
		to: identityEnd
]

{ #category : #parsing }
GtsV2FrameEnvelope >> read: item registry: registry reader: reader [
	heldRegistry := registry min: reader.
	self check: (item fields: 11) registry: registry reader: reader.
	^ self
]

{ #category : #validation }
GtsV2FrameEnvelope >> check: fields registry: registry reader: reader [
	| futureSignatures known parity contentWellTyped length digest storage stored bodyStart identifier signatures |
	futureSignatures := registry > reader.
	fields next uint.
	identityStart := fields offset.
	frameType := self observe: [ fields next uint ].
	(frameType isNotNil and: [ frameType = 0 or: [
		futureSignatures not and: [ frameType > (GtsV2UnknownContentCode lastFrameTypeFor: registry) ] ] ])
		ifTrue: [
			"A type of a later version that the reader implements is a forbidden combination in an older segment (P2-57)."
			self recordProblem: ((frameType > 0 and: [ frameType <= (GtsV2UnknownContentCode lastFrameTypeFor: reader) ])
				ifTrue: [ 'forbidden_combination' ]
				ifFalse: [ 'unregistered_value' ]) ].
	known := self isStructuralIndex or: [ self isStringIndex or: [ frameType isNotNil and: [ frameType between: 1 and: 16 ] ] ].
	parity := frameType = 16.
	critical := self observe: [ fields next flag ].
	((known or: [ self isRegistry3Metadata ]) and: [ critical ~= (frameType < 14) ])
		ifTrue: [ self recordProblem: 'forbidden_combination' ].
	transparent := self observe: [ fields next flag ].
	((known or: [ self isRegistry3Metadata ]) and: [ transparent ~= (parity or: [ self isStatePage ]) ])
		ifTrue: [ self recordProblem: 'forbidden_combination' ].
	"P8-6: a keys frame is noncritical, a sealed frame is critical, and neither is transparent."
	(reader >= 2 and: [ (frameType = 17 or: [ frameType = 18 ]) and: [ critical notNil and: [ transparent notNil and: [
		transparent or: [ critical ~= (frameType = 18) ] ] ] ] ])
		ifTrue: [ self recordProblem: 'forbidden_combination' ].
	content := fields next.
	contentWellTyped := self observe: [ self checkContent: content reader: reader. true ].
	self isStringIndex ifTrue: [ contentWellTyped := self observe: [ self checkStringIndexContent: content. true ] ].
	self isStatePage ifTrue: [ contentWellTyped := self observe: [ self checkStatePageContent: content. true ] ].
	self isStructuralIndex ifTrue: [
		"The preimage uses the common grammar. Registry 3 adds the index field checks."
		self observe: [
			| pair |
			pair := content fields: 2.
			pair next uint.
			pair next byteBodyOfSize: 32 ] ].
	length := self observe: [ fields next uint ].
	digest := self observe: [
		| field |
		field := fields next.
		field bytesStartingAt: (field byteBodyOfSize: 32) ].
	(frameType isNotNil and: [ critical isNotNil and: [ transparent isNotNil and: [
		contentWellTyped = true and: [ length isNotNil and: [ digest isNotNil ] ] ] ] ])
		ifTrue: [ identityEnd := fields offset ].
	storage := [ GtsV2Storage read: fields next registry: registry reader: reader ]
		on: GtsV2EnvelopeError
		do: [ :error |
			self recordProblem: error messageText.
			error messageText = 'forbidden_combination' ifTrue: [ referenceFault := true ].
			nil ].
	(storage isNotNil and: [
		(storage tag = 2 and: [ length = 0 ]) or: [ (parity and: [ storage tag ~= 1 ]) or: [ self breaksPlainStorage: storage ] ] ])
		ifTrue: [ self recordProblem: 'forbidden_combination' ].
	"An index payload that is not stored plain is damaged at step 0 of P1 5.4."
	(storage isNotNil and: [ frameType notNil and: [ frameType >= 25 and: [ self breaksPlainStorage: storage ] ] ])
		ifTrue: [ referenceFault := true ].
	(storage isNotNil and: [ storage isReference and: [
		registry < 3 or: [ (self isReferenceEligible and: [ length notNil and: [ length > 0 ] ]) not ] ] ])
		ifTrue: [ self recordProblem: 'forbidden_combination'. referenceFault := true ].
	stored := fields next.
	bodyStart := self observe: [ stored byteBodyOfSize: nil ].
	(storage isNotNil and: [ storage isReference and: [ bodyStart notNil and: [ stored end - bodyStart > 0 ] ] ])
		ifTrue: [ self recordProblem: 'forbidden_combination'. referenceFault := true ].
	identifier := fields next.
	self observe: [ identifier byteBodyOfSize: 32 ].
	storedIdentifier := identifier observedIdentifier.
	signatures := fields next.
	signatureRecords := self observe: [
		self checkSignatures: signatures newer: futureSignatures.
		signatures ].
	"A list on a parity frame is parity damage; the list itself is still judged, and a parity frame whose transparent field is not true carries signature results (P6-3)."
	((parity or: [ self isStatePage or: [ self isCertification ] ]) and: [ signatureRecords isNotNil and: [ signatureRecords list hasNext ] ])
		ifTrue: [ self recordProblem: 'forbidden_combination' ].
	(length isNotNil and: [ (frameType = 8 and: [ length = 0 ])
		or: [ (#(12 14) includes: frameType) and: [ length ~= 0 ] ] ])
		ifTrue: [ self recordProblem: 'out_of_range' ].
	payload := (GtsV2FramePayload length: length digest: digest storage: storage stored: stored
		bodyStart: bodyStart contentSize: content size signaturesSize: signatures size)
		referenceFault: referenceFault = true;
		judgesStoredBytes: (heldRegistry >= 2 and: [ frameType = 18 ]);
		yourself
]

{ #category : #validation }
GtsV2FrameEnvelope >> observe: aBlock [
	^ aBlock on: GtsV2EnvelopeError do: [ :error |
		self recordProblem: error messageText.
		nil ]
]

{ #category : #validation }
GtsV2FrameEnvelope >> recordProblem: reason [
	problem ifNil: [ problem := reason ]
]

{ #category : #validation }
GtsV2FrameEnvelope >> checkContent: item reader: reader [
	"P1 3.1: the content record of the frame type. A reader of registry version 2 or later knows the records of keys and sealed frames (P8 4.2, 6.1) and judges them whatever the segment's version."
	| shape fields |
	frameType ifNil: [ ^ item checkGrammarUpTo: item end ].
	shape := (reader >= 2 and: [ frameType = 17 or: [ frameType = 18 ] ])
		ifTrue: [ frameType = 17 ifTrue: [ #(uint uint) ] ifFalse: [ #(uint uint digest) ] ]
		ifFalse: [ #(
		(uint runs uint uint)
		(uint uint) (uint uint) (uint uint)
		(uint) (uint) (uint)
		(digest) (digest media) (digest uint media uint) (digest uint uint)
		(name uint media) (uint uint) (uint digest) (uint digest)
		(uint uint uint digest digest)) at: frameType ifAbsent: [ nil ] ].
	shape ifNil: [ ^ item checkGrammarUpTo: item end ].
	fields := item fields: shape size.
	shape do: [ :role | self checkField: fields next role: role ]
]

{ #category : #validation }
GtsV2FrameEnvelope >> checkStringIndexContent: item [
	"P1 3.2: the content record of a string_index, whose values are judged after the link check."
	| fields algorithm name |
	fields := item fields: 6.
	fields next uint.
	self checkOption: fields next do: [ :member | member uint ].
	name := fields next fields: 2.
	algorithm := name next uint.
	name next byteBodyOfSize: (algorithm = 1 ifTrue: [ 32 ] ifFalse: [ nil ]).
	fields next uint.
	fields next uint.
	fields next uint
]

{ #category : #validation }
GtsV2FrameEnvelope >> checkStatePageContent: item [
	"P1 3.2: the content record of a state_page, whose values GtsV2StatePageFrame judges after the link and payload checks."
	| fields pin name algorithm |
	fields := item fields: 6.
	fields next uint.
	fields next byteBodyOfSize: 32.
	pin := fields next fields: 2.
	name := pin next fields: 2.
	algorithm := name next uint.
	name next byteBodyOfSize: (algorithm = 1 ifTrue: [ 32 ] ifFalse: [ nil ]).
	pin next uint.
	fields next uint.
	fields next uint.
	fields next uint
]

{ #category : #validation }
GtsV2FrameEnvelope >> checkField: field role: role [
	role = #uint ifTrue: [ ^ field uint ].
	role = #digest ifTrue: [ ^ field byteBodyOfSize: 32 ].
	role = #media ifTrue: [ ^ self checkMediaOption: field ].
	role = #name ifTrue: [
		| pair algorithm |
		pair := field fields: 2.
		algorithm := pair next uint.
		^ pair next byteBodyOfSize: (algorithm = 1 ifTrue: [ 32 ] ifFalse: [ nil ]) ].
	self checkRuns: field
]

{ #category : #validation }
GtsV2FrameEnvelope >> checkRuns: field [
	| runs pair |
	runs := field list.
	[ runs hasNext ] whileTrue: [
		pair := runs next fields: 2.
		pair next uint.
		pair next uint ]
]

{ #category : #validation }
GtsV2FrameEnvelope >> checkMediaOption: field [
	self checkOption: field do: [ :text | text typedHead: 3 ]
]

{ #category : #validation }
GtsV2FrameEnvelope >> checkOption: field do: aBlock [
	"The shape of an option. Its tag is a value of the content record, judged by the part that owns the field."
	| head fields tag |
	head := field typedHead: 4.
	head argument = 0 ifTrue: [ GtsV2EnvelopeError signal: 'wrong_length' ].
	fields := field list.
	tag := fields next uint.
	(tag between: 1 and: 2) ifTrue: [
		tag = head argument ifFalse: [ GtsV2EnvelopeError signal: 'wrong_length' ].
		tag = 2 ifTrue: [ aBlock value: fields next ] ].
	field checkGrammarUpTo: field end
]

{ #category : #validation }
GtsV2FrameEnvelope >> checkSignatures: field newer: newer [
	| signatures previous record fields algorithm valueStart orderKey |
	signatures := field list.
	[ signatures hasNext ] whileTrue: [
		record := signatures next.
		fields := record fields: 3.
		algorithm := fields next uint.
		(algorithm < 2 or: [ newer not and: [ algorithm > 2 ] ])
			ifTrue: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
		fields next byteBodyOfSize: 32.
		valueStart := fields next byteBodyOfSize: nil.
		orderKey := record cappedAt: valueStart + 3373.
		(previous isNotNil and: [ (previous compare: orderKey) >= 0 ])
			ifTrue: [ GtsV2EnvelopeError signal: 'unordered_or_repeated' ].
		previous := orderKey ]
]

{ #category : #copying }
GtsV2FrameEnvelope >> sealedInnerType: type content: contentBytes critical: flag [
	"A copy of the envelope that stands as the inner frame of a sealed frame (P8 6.7): the frame type, the content record and the critical and transparent columns of the inner type, with the identifier and the signatures of the sealed frame."
	| copy |
	copy := self copy.
	copy sealedAdoptType: type critical: flag content: (GtsV2Field
		walker: (GtsV2CborWalker on: contentBytes)
		from: 1
		to: contentBytes size + 1).
	^ copy
]

{ #category : #private }
GtsV2FrameEnvelope >> sealedAdoptType: type critical: flag content: field [
	frameType := type.
	content := field.
	critical := flag.
	transparent := false.
	problem := nil
]

{ #category : #testing }
GtsV2FrameEnvelope >> isStructuralIndex [
	^ frameType = 21 and: [ heldRegistry >= 3 ]
]

{ #category : #testing }
GtsV2FrameEnvelope >> isStringIndex [
	"The string_index frame of P5 4.6, a frame of registry 3 that a reader of registry 3 holds."
	^ frameType = 25 and: [ heldRegistry >= 3 ]
]

{ #category : #testing }
GtsV2FrameEnvelope >> isRegistry3Metadata [
	"The frame types of registry 3 that never carry content (P7 1.3): snapshot, certification, structural_index, summary, state_page, executable, string_index and source_index."
	^ frameType notNil and: [ (frameType between: 19 and: 26) and: [ heldRegistry >= 3 ] ]
]

{ #category : #testing }
GtsV2FrameEnvelope >> breaksPlainStorage: storage [
	"Whether a frame of a registry 3 type whose payload is stored plain (P1 3.2, P11 1.1) has another storage form that the reader holds. An unknown form is judged as an unknown codec (P2-60)."
	^ self isRegistry3Metadata and: [ (frameType = 20 or: [ frameType between: 23 and: 26 ]) and: [ storage isZstd or: [ storage isReference ] ] ]
]

{ #category : #testing }
GtsV2FrameEnvelope >> isCertification [
	"The certification frame of P11 1.1, which has no signatures."
	^ frameType = 20 and: [ heldRegistry >= 3 ]
]

{ #category : #testing }
GtsV2FrameEnvelope >> isStatePage [
	"The state_page frame of P12-4, the one transparent type of registry 3."
	^ frameType = GtsV2StatePageFrame frameType and: [ heldRegistry >= 3 ]
]

{ #category : #testing }
GtsV2FrameEnvelope >> isReferenceEligible [
	"P1-40a: the types 1 through 11 and 13 may refer to an earlier payload of the segment."
	^ frameType notNil and: [ (frameType between: 1 and: 11) or: [ frameType = 13 ] ]
]

{ #category : #accessing }
GtsV2FrameEnvelope >> heldRegistry [
	^ heldRegistry
]
