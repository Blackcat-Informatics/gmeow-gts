"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2RegistryVersionTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #private }
GtsV2RegistryVersionTest >> hash: bytes as: context [
	^ GtsHex encode: (GtsBlake3 deriveWith: context bytes: bytes)
]

{ #category : #private }
GtsV2RegistryVersionTest >> headerAt: version algorithm: algorithm canonical: canonical [
	^ '8701020' , version printString , algorithm , '8101' , canonical , '8101'
]

{ #category : #private }
GtsV2RegistryVersionTest >> headerAt: version [
	^ self headerAt: version algorithm: '01' canonical: '8101'
]

{ #category : #private }
GtsV2RegistryVersionTest >> blob [
	^ '815820' , (self hash: #[97] as: 'gts2 unit')
]

{ #category : #private }
GtsV2RegistryVersionTest >> headerIdentifier: header [
	^ self hash: (GtsHex decode: header) as: 'gts2 header'
]

{ #category : #private }
GtsV2RegistryVersionTest >> head: major of: value [
	"The shortest head of a value below 256."
	^ GtsHex encode: (value < 24
		ifTrue: [ ByteArray with: major * 32 + value ]
		ifFalse: [ ByteArray with: major * 32 + 24 with: value ])
]

{ #category : #private }
GtsV2RegistryVersionTest >> frameAfter: predecessor type: type content: content storage: storage payload: payload [
	"A frame linked to predecessor. The type is the frame type with its two flags, all in hexadecimal."
	| body identity |
	body := GtsHex decode: payload.
	identity := type , content , (self head: 0 of: body size) , '5820' , (self hash: body as: 'gts2 payload').
	^ '8b02' , identity , storage , (self head: 2 of: body size) , payload
		, '5820' , (self hash: (GtsHex decode: '875820' , predecessor , identity) as: 'gts2 frame') , '80'
]

{ #category : #private }
GtsV2RegistryVersionTest >> fileAt: version type: type content: content storage: storage payload: payload [
	"A header and one linked frame."
	| header |
	header := self headerAt: version.
	^ header , (self frameAfter: (self headerIdentifier: header) type: type content: content storage: storage payload: payload)
]

{ #category : #private }
GtsV2RegistryVersionTest >> after: opener blobHolding: item linkedTo: predecessor [
	"The opener and a blob frame whose payload holds the item."
	^ opener , (self frameAfter: predecessor type: '08f5f4' content: self blob storage: '8101' payload: '7878' , item , '7979')
]

{ #category : #private }
GtsV2RegistryVersionTest >> fileAt: version holdingResync: aBlock [
	"The file that aBlock answers for a resync item that states its own offset in the file, and that offset."
	| offset pattern |
	offset := 0.
	pattern := GtsHex encode: GtsV2ResyncScan pattern.
	[ | fields file place |
	fields := (pattern allButFirst: 2) , '0' , version printString , '0181018101' , (self head: 0 of: offset) , '810180'.
	file := aBlock value: '8b' , fields , '5820' , (self headerIdentifier: '8a' , fields).
	place := (file findString: pattern) - 1 // 2.
	place = offset ifTrue: [ ^ { file. offset } ].
	offset := place ] repeat
]

{ #category : #private }
GtsV2RegistryVersionTest >> segmentsIn: file access: access [
	"The segment records of a read by a reader of registry version 3."
	| read |
	read := GtsV2ContentRead on: (GtsHex decode: file).
	read capacity: (GtsV2ReadCapacity fromDictionary: (Dictionary new at: 'access' put: access; yourself)).
	^ (read readers: 2 registryVersion: 3; result) seventh at: 2
]

{ #category : #private }
GtsV2RegistryVersionTest >> assert: file hasSegments: extents malformed: position [
	"The offset and the length of each segment, and the position of the one segment whose opener is malformed with an unregistered value."
	#( 'whole' 'forward' ) do: [ :access |
		| segments |
		segments := self segmentsIn: file access: access.
		self assert: (segments collect: [ :segment | { segment second. segment third } ]) asArray equals: extents.
		self assert: ((segments at: position) at: 18) first first equals: 7 ]
]

{ #category : #private }
GtsV2RegistryVersionTest >> findingsIn: file access: access [
	"A read by a reader of registry version 3 (P2-57 to P2-64). Answers the code and reason of each finding of the first segment, those of the version and the tail aside."
	| segment found |
	segment := (self segmentsIn: file access: access) first.
	found := OrderedCollection withAll: (segment at: 18).
	(segment at: 17) do: [ :frame | found addAll: (frame at: 11) ].
	^ ((found reject: [ :finding | #(4 17 44) includes: finding first ])
		collect: [ :finding | { finding first. finding second size = 2 ifTrue: [ finding second second ] } ]) asArray
]

{ #category : #private }
GtsV2RegistryVersionTest >> payloadFindingsOf: frame [
	"The code and reason of each finding of a frame record that names an unknown value, damage or a capacity."
	^ (((frame at: 11) select: [ :finding | #(5 13 20) includes: finding first ])
		collect: [ :finding | { finding first. finding second second } ]) asArray
]

{ #category : #private }
GtsV2RegistryVersionTest >> assert: aBlock finds: expected [
	"The file that aBlock answers for the segment versions 2, 3 and 4 has the finding at the same place of expected, or none for nil."
	#( 'whole' 'forward' ) do: [ :access |
		expected withIndexDo: [ :finding :index |
			self
				assert: (self findingsIn: (aBlock value: index + 1) access: access)
				equals: (finding ifNil: [ #() ] ifNotNil: [ { finding } ]) ] ]
]

{ #category : #private }
GtsV2RegistryVersionTest >> assert: aBlock findsAll: expected [
	"The file that aBlock answers for the segment versions 2, 3 and 4 has exactly the findings at the same place of expected, in order."
	#( 'whole' 'forward' ) do: [ :access |
		expected withIndexDo: [ :findings :index |
			self
				assert: (self findingsIn: (aBlock value: index + 1) access: access)
				equals: findings ] ]
]

{ #category : #private }
GtsV2RegistryVersionTest >> identifierOf: frame [
	"The stored identifier of a frame without a signature."
	^ (frame allButLast: 2) last: 64
]

{ #category : #private }
GtsV2RegistryVersionTest >> fileAt: version blobThen: type content: content payload: payload [
	"A header, a blob frame and one frame linked to it."
	| header blob |
	header := self headerAt: version.
	blob := self frameAfter: (self headerIdentifier: header) type: '08f5f4' content: self blob storage: '8101' payload: '61'.
	^ header , blob , (self frameAfter: (self identifierOf: blob) type: type content: content storage: '8101' payload: payload)
]

{ #category : #private }
GtsV2RegistryVersionTest >> encode: value [
	^ GtsHex encode: (GtsCborWriter encode: value)
]

{ #category : #private }
GtsV2RegistryVersionTest >> longFrameAfter: predecessor type: type content: content payload: body [
	"A plain frame whose payload can be longer than the head that frameAfter:type:content:storage:payload: writes."
	| identity |
	identity := type , content , (self encode: body size) , '5820' , (self hash: body as: 'gts2 payload').
	^ '8b02' , identity , '8101' , (self encode: body)
		, '5820' , (self hash: (GtsHex decode: '875820' , predecessor , identity) as: 'gts2 frame') , '80'
]

{ #category : #private }
GtsV2RegistryVersionTest >> commitAfter: identifiers [
	"A commit frame over the header identifier and the frame identifiers."
	| range |
	range := GtsV2Range new.
	identifiers do: [ :each | range add: (GtsHex decode: each) ].
	^ self frameAfter: identifiers last type: '0ef4f4' content: (self encode: { identifiers size - 1. range root }) storage: '8101' payload: ''
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAStorageFormIsUnknownOnlyAboveTheVersionOfTheReader [
	| codec |
	codec := '83020250' , ((self hash: #[129 2 97] as: 'gts2 stored') first: 32).
	{ '820400'. codec } do: [ :storage |
		self
			assert: [ :v | self fileAt: v type: '08f5f4' content: self blob storage: storage payload: '61' ]
			finds: #( #(7 7) #(7 7) #(5 1) ) ].
	"P1-40c, step 2: a reference to an unchecked target takes its reason without a finding, and a refusal of the length that the reference declares is a finding of its own."
	{
		{ '820400'. 'stored_bytes_per_frame'. 100. #( #(5 1) ). #(3 1). #(3 8). #() }.
		{ '8101'. 'stored_bytes_per_frame'. 40. #( #(20 31) ). #(3 2). #(3 7). #() }.
		{ '8101'. 'decoded_bytes_per_frame'. 40. #( #(20 30) ). #(3 2). #(3 7). #( #(20 30) ) }
	} do: [ :row |
		| header body target reference |
		header := self headerAt: 4.
		body := String new: 100 withAll: $6.
		target := self frameAfter: (self headerIdentifier: header) type: '08f5f4' content: self blob storage: row first payload: body.
		reference := (self frameAfter: (self identifierOf: target) type: '08f5f4' content: self blob storage: '820300' payload: body)
			copyReplaceAll: '8203005832' , body with: '82030040'.
		#( 'whole' 'forward' ) do: [ :access |
			| read frames |
			read := GtsV2ContentRead on: (GtsHex decode: header , target , reference).
			read capacity: (GtsV2ReadCapacity fromDictionary: (Dictionary new
				at: 'access' put: access;
				at: row second put: row third;
				yourself)).
			frames := ((read readers: 2 registryVersion: 3; result) seventh at: 2) first at: 17.
			self assert: (self payloadFindingsOf: frames first) equals: row fourth.
			frames do: [ :frame |
				self assert: (frame at: 6) equals: row fifth.
				self assert: (frame at: 9) equals: row sixth ].
			self assert: (self payloadFindingsOf: frames second) equals: row seventh ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAFrameTypeIsUnknownOnlyAboveTheVersionOfTheReader [
	self
		assert: [ :v | self fileAt: v type: '1863f4f4' content: self blob storage: '8101' payload: '61' ]
		finds: #( #(7 7) #(7 7) #(5 2) ).
	self
		assert: [ :v | self fileAt: v type: '1863f5f4' content: self blob storage: '8101' payload: '61' ]
		finds: #( #(7 7) #(7 7) #(6 nil) ).
	self
		assert: [ :v | self fileAt: v type: '13f4f4' content: '80' storage: '820400' payload: '820283030180' ]
		finds: #( #(7 10) #(7 7) #(5 1) ).
	self
		assert: [ :v | self fileAt: v type: '181af5f4' content: '850101010001' storage: '8101' payload: '61' ]
		finds: #( #(7 10) #(7 10) #(7 10) ).
	"P4-41: only a folded blob names a chunk, so one after a frame that stops the fold or with a broken link leaves the chunk unreferenced in a whole read."
	#( #(false false false) #(true false true) #(false true true) ) do: [ :row |
		| header chunk between blob file |
		header := self headerAt: 4.
		chunk := self frameAfter: (self headerIdentifier: header) type: '08f5f4' content: self blob storage: '8101' payload: '61'.
		between := row first
			ifTrue: [ self frameAfter: (self identifierOf: chunk) type: '1863f5f4' content: '80' storage: '8101' payload: '61' ]
			ifFalse: [ '' ].
		blob := self
			frameAfter: (row second
				ifTrue: [ String new: 64 withAll: $0 ]
				ifFalse: [ self identifierOf: chunk , between ])
			type: '09f5f4'
			content: '82' , (self blob allButFirst: 2) , '8101'
			storage: '8101'
			payload: '61'.
		file := header , chunk , between , blob.
		#( 'whole' 'forward' ) do: [ :access |
			| frames |
			frames := (self segmentsIn: file access: access) first at: 17.
			self assert: (frames last at: 9) first equals: (row third ifTrue: [ 3 ] ifFalse: [ 1 ]).
			self
				assert: ((frames first at: 11) anySatisfy: [ :finding | finding first = 44 ])
				equals: (row third and: [ access = 'whole' ]) ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAHeaderFieldIsUnknownOnlyAboveTheVersionOfTheReader [
	self assert: [ :v | self headerAt: v algorithm: '07' canonical: '8101' ] finds: #( #(7 7) #(7 7) nil ).
	self assert: [ :v | self headerAt: v algorithm: '01' canonical: '820207' ] finds: #( #(7 7) #(7 7) nil )
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAContentValueOrItemIsUnknownOnlyAboveTheVersionOfTheReader [
	| zero |
	self
		assert: [ :v | self fileAt: v type: '01f5f4' content: '8400818201010901' storage: '8101' payload: '' ]
		finds: #( #(7 7) #(7 7) #(6 nil) ).
	self
		assert: [ :v | (self fileAt: v type: '08f5f4' content: self blob storage: '8101' payload: '61') , '820900' ]
		finds: #( #(7 7) #(7 7) #(5 84) ).
	zero := '5820' , (String new: 64 withAll: $0).
	self
		assert: [ :v | self fileAt: v type: '10f4f5' content: '85020001' , zero , zero storage: '8101' payload: '61' ]
		finds: #( #(30 nil) #(30 nil) #(5 2) ).
	"An index that holds a frame type of a later version is a frame of unknown type, and none of its claims is checked (P2-62)."
	self
		assert: [ :v | self fileAt: v type: '0ff4f4' content: '8200' , zero storage: '8101' payload: '868182181b01808400000080' , zero , '810180' ]
		finds: #( #(7 7) #(7 7) #(5 2) ).
	"P7 3, the steps: the missing value and the forward reference of one terms frame are both of the step FOLD, so their bytes order them."
	self
		assert: [ :v | self
			fileAt: v
			type: '01f5f4'
			content: '8400828207018204010201'
			storage: '8101'
			payload: '82828307815820' , (String new: 64 withAll: $5) , '8103840481098109810980' ]
		findsAll: #( #( #(19 26) #(22 nil) ) #( #(19 26) #(22 nil) ) #( #(19 26) #(22 nil) ) ).
	"P7 3.3, R11: a value of a later version stops the fold, at a terms frame only where its id_base is the expected base (P3-6). No keys frame after the stop is applied and no sealed frame is opened."
	#( #('00' true) #('05' false) ) do: [ :row |
		| header terms keys sealed file stopped |
		header := self headerAt: 4.
		terms := self frameAfter: (self headerIdentifier: header) type: '01f5f4' content: '84' , row first , '818201010901' storage: '8101' payload: '828184018100810343613a6280'.
		keys := self
			frameAfter: (self identifierOf: terms)
			type: '11f4f4'
			content: '820100'
			storage: '8101'
			payload: '8281835820' , (String new: 64 withAll: $7) , '014080'.
		sealed := self
			frameAfter: (self identifierOf: keys)
			type: '12f5f4'
			content: '8300025820' , (String new: 64 withAll: $0)
			storage: '8101'
			payload: (String new: 40 withAll: $6).
		file := header , terms , keys , sealed.
		stopped := row second.
		#( 'whole' 'forward' ) do: [ :access |
			| read result frames |
			read := GtsV2ContentRead on: (GtsHex decode: file).
			read capacity: (GtsV2ReadCapacity fromDictionary: (Dictionary new at: 'access' put: access; yourself)).
			result := (read readers: 2 registryVersion: 3; result) seventh.
			frames := (result at: 2) first at: 17.
			self
				assert: (frames collect: [ :frame | frame at: 9 ]) asArray
				equals: (stopped ifTrue: [ #( #(3 4) #(3 5) #(3 5) ) ] ifFalse: [ #( #(3 2) #(1) #(3 9) ) ]).
			self
				assert: (frames last at: 11) isEmpty
				equals: stopped.
			self assert: (result at: 5) equals: #(2 0 1 0) ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAnOpenerThatVersionOneReadsLosesNoFraming [
	"P1 6.7, test 2: a hash algorithm that only this reader finds malformed starts no scan of the opener or of the item before it."
	| holding |
	holding := [ :v | self fileAt: v holdingResync: [ :item |
		((self headerAt: v algorithm: '07' canonical: '8101') allButLast: 4)
			, '820282' , (self head: 2 of: item size // 2) , item , '01' ] ].
	#( 2 3 ) do: [ :v |
		| file later |
		file := (holding value: v) first.
		self assert: file hasSegments: { { 0. file size // 2 } } malformed: 1.
		later := self headerAt: v algorithm: '07' canonical: '8101'.
		file := (self fileAt: v holdingResync: [ :item |
			(self after: (self headerAt: v) blobHolding: item linkedTo: (self headerIdentifier: (self headerAt: v))) , later ]) first.
		self
			assert: file
			hasSegments: { { 0. file size - later size // 2 }. { file size - later size // 2. later size // 2 } }
			malformed: 2 ].
	"A reader of version 1 cannot read the header of version 1 either."
	#( 'whole' 'forward' ) do: [ :access |
		| found |
		found := holding value: 1.
		self assert: (self segmentsIn: found first access: access) last second equals: found second ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testTheChainOfVersionOneDecidesFraming [
	"P1 6.7, test 3: the links after an opener that only this reader finds malformed still decide framing, and so does the frame of a type outside version 1 whose content only this reader judges."
	#( 2 3 ) do: [ :v |
		| opener linked broken unknown |
		opener := self headerAt: v algorithm: '01' canonical: '820207'.
		linked := (self fileAt: v holdingResync: [ :item |
			self after: opener blobHolding: item linkedTo: (self headerIdentifier: opener) ]) first.
		self assert: linked hasSegments: { { 0. linked size // 2 } } malformed: 1.
		broken := self fileAt: v holdingResync: [ :item |
			self after: opener blobHolding: item linkedTo: (String new: 64 withAll: $0) ].
		self
			assert: broken first
			hasSegments: { { 0. opener size // 2 }. { broken second. 65 } }
			malformed: 1.
		unknown := (self fileAt: v holdingResync: [ :item |
			self fileAt: v type: '16f4f4' content: '80' storage: '8101' payload: item ]) first.
		#( 'whole' 'forward' ) do: [ :access |
			self assert: (self segmentsIn: unknown access: access) size equals: 1 ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testTheEnvelopeOfAHeldTypeIsJudgedInFieldOrder [
	"P1 3.1 and P1-42: the flags of every held type come before its content and its storage, the shape of the content is a field rule in a segment of any version, and a storage tag of a later version is no field failure. The payload check of a sealed frame does not depend on the tag."
	| codec sealed |
	codec := '83020250' , ((self hash: #[129 2 97] as: 'gts2 stored') first: 32).
	sealed := '8300005820' , (String new: 64 withAll: $0).
	self assert: [ :v | self fileAt: v type: '11f5f5' content: '80' storage: '8101' payload: '61' ]
		findsAll: #( #( #(7 10) ) #( #(7 10) ) #( #(7 10) ) ).
	self assert: [ :v | self fileAt: v type: '12f4f4' content: sealed storage: '820400' payload: '61' ]
		findsAll: #( #( #(7 10) ) #( #(7 10) ) #( #(7 10) ) ).
	self assert: [ :v | self fileAt: v type: '11f5f5' content: '820100' storage: '820400' payload: '61' ]
		findsAll: #( #( #(7 10) ) #( #(7 10) ) #( #(7 10) #(5 1) ) ).
	#( '16f4f4' '1818f4f4' '181af4f4' ) do: [ :type |
		self assert: [ :v | self fileAt: v type: type content: '80' storage: '8101' payload: '61' ]
			findsAll: #( #( #(7 10) ) #( #(7 5) ) #( #(7 5) ) ) ].
	"A type stored plain, in a recognized form with an unknown codec and in an unknown form."
	self assert: [ :v | self fileAt: v type: '1818f4f4' content: '8101' storage: codec payload: '61' ]
		findsAll: #( #( #(7 10) ) #( #(7 7) ) #( #(7 10) #(5 1) ) ).
	self assert: [ :v | self fileAt: v type: '1818f4f4' content: '8101' storage: '820400' payload: '61' ]
		findsAll: #( #( #(7 10) ) #( #(7 7) ) #( #(5 1) ) ).
	self assert: [ :v | self fileAt: v type: '181af4f4' content: '850101010001' storage: codec payload: '61' ]
		findsAll: #( #( #(7 10) ) #( #(7 7) ) #( #(7 10) ) )
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAFrameWithAnIllShapedContentWitnessesNoHealing [
	"P1 5.1: the frame after a damaged identifier heals it only when its own content record has its shape."
	| file |
	#( #('820001' true) #('80' false) ) do: [ :row |
		| header damaged computed next link |
		header := self headerAt: 3.
		damaged := self frameAfter: (self headerIdentifier: header) type: '08f5f4' content: self blob storage: '8101' payload: '61'.
		computed := self identifierOf: damaged.
		next := self frameAfter: computed type: '16f4f4' content: row first storage: '8101' payload: '80'.
		file := header , (damaged allButLast: 66) , (String new: 64 withAll: $0) , '80' , next.
		#( 'whole' 'forward' ) do: [ :access |
			link := (((self segmentsIn: file access: access) first at: 17) first at: 5).
			self assert: link equals: (row last ifTrue: [ 2 ] ifFalse: [ 3 ]) ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAValueIsUnknownOnlyAboveTheVersionOfTheReader [
	"P2-57, P2-62 and P1 3.3: a value of a later version makes a frame one of unknown type by its own critical flag; the role of a snapshot (P10 4.1) and an interval (P5-23a) are violations in a segment of any version."
	| zero |
	zero := '5820' , (String new: 64 withAll: $0).
	{
		{ '02f5f4'. '820901'. '80'. #( #(7 7) #(7 7) #(6 nil) ) }.
		{ '06f5f4'. '8101'. '81828201008201820900'. #( #(7 7) #(7 7) #(6 nil) ) }.
		{ '0cf5f4'. '8382094100008101'. ''. #( #(7 7) #(7 7) #(6 nil) ) }.
		{ '13f4f4'. '80'. '820980'. #( #(7 10) #(7 7) #(7 7) ) }.
		{ '1819f4f4'. '860081018201' , zero , '010901'. '80'. #( #(7 10) #(7 7) #(5 2) ) }.
		{ '1818f4f4'. '8102'. '80'. #( #(7 10) #(7 6) #(5 2) ) }.
		{ '181af4f4'. '850901010001'. '80'. #( #(7 10) #(7 7) #(5 2) ) }.
		{ '181af4f4'. '850101010001'. '80'. #( #(7 10) nil nil ) }.
		{ '181af4f4'. '850101010101'. '80'. #( #(7 10) #(7 6) #(7 6) ) }.
		{ '16f4f4'. '820002'. '80'. #( #(7 10) #(7 6) #(7 6) ) }.
		{ '16f4f4'. '820001'. '818309'. #( #(7 10) #(7 7) #(5 2) ) }.
		{ '14f4f4'. '80'. '80'. #( #(7 10) #(7 10) #(7 10) ) }
	} do: [ :row |
		self
			assert: [ :v | self fileAt: v blobThen: row first content: row second payload: row third ]
			finds: row last ].
	"A page judges its definition pin before the bank."
	self
		assert: [ :v | self fileAt: v type: '17f4f5' content: '8602' , zero , '828209' , zero , '01020009' storage: '8101' payload: '61' ]
		finds: #( #(7 10) #(7 7) #(5 2) )
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAHeadOfAnotherTypeComesBeforeItsMissingBytes [
	"P1 1.4: a head read whole of another type is a wrong type, also where the bytes that it announces are cut short."
	#( #('02f5f4' '820101') #('06f5f4' '8101') #('01f5f4' '8400818201010101') #('13f4f4' '80') #('16f4f4' '820001') ) do: [ :row |
		self
			assert: [ :v | self fileAt: v blobThen: row first content: row last payload: '4f' ]
			finds: { ((row first beginsWith: '1') ifTrue: [ #(7 10) ] ifFalse: [ #(7 4) ]). #(7 4). #(7 4) } ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAPostingGroupHasOneRepresentation [
	"P5-23g: the shorter of the list of differences and the bitmap, the list for equal lengths, with ordinals of 64 bits. A well-formed group that does not state the unit of the covered frame is a false claim (P5-23h)."
	| key group |
	key := '5820' , (String new: 64 withAll: $0).
	group := [ :rest | '8185' , key , '00' , rest ].
	{
		{ group value: '00f480'. #(18 105) }.
		{ group value: '00f48101'. #(18 105) }.
		{ group value: '00f54103'. #(7 3) }.
		{ group value: '00f4820101'. #(7 3) }.
		{ group value: '00f54107'. #(18 105) }.
		{ group value: '00f5410f'. #(18 105) }.
		{ group value: '00f483010101'. #(7 3) }.
		{ group value: '00f5410e'. #(7 3) }.
		{ group value: '00f48100'. #(7 8) }.
		{ group value: '1bfffffffffffffffff48101'. #(7 6) }.
		{ group value: '1bfffffffffffffffff5410f'. #(7 6) }
	} do: [ :row |
		self
			assert: [ :v | self fileAt: v blobThen: '181af4f4' content: '850101010001' payload: row first ]
			finds: { #(7 10). row last. row last } ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAnUncountedValueOfAPartLosesNoFraming [
	"P1 6.7, test 3: a decoded length that the part of a chunk refuses starts no scan of the frame before it."
	| read |
	read := self fileAt: 3 holdingResync: [ :item |
		| header blob |
		header := self headerAt: 3.
		blob := self frameAfter: (self headerIdentifier: header) type: '08f5f4' content: self blob storage: '8101' payload: '7878' , item , '7979'.
		header , blob , (self frameAfter: (self identifierOf: blob) type: '08f5f4' content: self blob storage: '8101' payload: '') ].
	#( 'whole' 'forward' ) do: [ :access |
		self assert: (self segmentsIn: read first access: access) size equals: 1 ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testARegionCountsAgainstTheItemLimitAndATornItemDoesNot [
	"P1 6.7, THE ORDER, step 4, and P7 section 4: a region at which the count of items reaches the limit runs to the end of the input, and a candidate after a torn item is tested while its acceptance keeps the count within the limit."
	| region torn |
	region := (self fileAt: 3 holdingResync: [ :item | (self headerAt: 3) , '1c' , item ]) first.
	torn := (self fileAt: 3 holdingResync: [ :item | (self headerAt: 3) , '5a00010000' , item ]) first.
	{
		{ region. 2. #( #(0 11) ). { 8. 11. region size // 2 - 11 } }.
		{ region. 3. { #(0 12). { 12. region size // 2 - 12 } }. #(8 11 1) }.
		{ torn. 2. { #(0 11). { 16. torn size // 2 - 16 } }. #(9 11 5) }
	} do: [ :row |
		#( 'whole' 'forward' ) do: [ :access |
			| read result |
			read := GtsV2ContentRead on: (GtsHex decode: row first).
			read capacity: (GtsV2ReadCapacity fromDictionary: (Dictionary new
				at: 'access' put: access;
				at: 'items_per_read' put: row second;
				yourself)).
			result := (read readers: 2 registryVersion: 3; result) seventh.
			self
				assert: ((result at: 2) collect: [ :segment | { segment second. segment third } ]) asArray
				equals: row third.
			self
				assert: ((result at: 3) collect: [ :finding | { finding first. finding fifth second. finding sixth second } ]) asArray
				equals: { row fourth } ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAWholeReadThatStopsHasNoFindingOfTheFold [
	"P7 section 1, THE SIGN, and 3.7: a read that stops at the item limit forms no fold of the file. The access whole then has no finding of the step FOLD, and the access forward keeps those of the frames read."
	| header terms file |
	header := self headerAt: 3.
	terms := self
		frameAfter: (self headerIdentifier: header)
		type: '01f5f4'
		content: '8400828207018204010201'
		storage: '8101'
		payload: '82828307815820' , (String new: 64 withAll: $5) , '8103840481098109810980'.
	file := header , terms , (self frameAfter: (self identifierOf: terms) type: '08f5f4' content: self blob storage: '8101' payload: '61').
	{ 'whole' -> #(). 'forward' -> #(19 22) } do: [ :row |
		| read frames |
		read := GtsV2ContentRead on: (GtsHex decode: file).
		read capacity: (GtsV2ReadCapacity fromDictionary: (Dictionary new
			at: 'access' put: row key;
			at: 'items_per_read' put: 2;
			yourself)).
		frames := ((read readers: 2 registryVersion: 3; result) seventh at: 2) first at: 17.
		self assert: frames size equals: 1.
		self
			assert: (((frames first at: 11) collect: [ :finding | finding first ]) reject: [ :code | code = 17 ]) asArray
			equals: row value ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAForwardReadResumesAtNoParityFrame [
	"P5 7.1: damaged bytes before a valid parity frame end a forward read, and a whole read resumes at the frame."
	| file |
	file := GtsHex encode: ('/workspace/vectors/v2/P5/recover-length.with-parity.bin' asFileReference
		binaryReadStreamDo: [ :stream | stream upToEnd ]).
	self deny: ((self segmentsIn: file access: 'whole') first at: 17) isEmpty.
	self assert: ((self segmentsIn: file access: 'forward') first at: 17) isEmpty.
	self assert: (self segmentsIn: file access: 'forward') first third equals: 11
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testASnapshotLocatorClosesItsDedicatedSegment [
	"P1 2.6a: the place, then the record, then the claim against the opener and the close of P10 QD-3."
	| header root commit close digest |
	digest := ByteArray new: 32.
	header := self headerAt: 3.
	root := self longFrameAfter: (self headerIdentifier: header) type: '13f4f4' content: '80'
		payload: (GtsCborWriter encode: { 1. { 1. #(1). { digest. 1. 1. 1 } } }).
	commit := self commitAfter: { self headerIdentifier: header. self identifierOf: root }.
	close := header , root , commit.
	{
		{ close size // 2. nil }.
		{ close size // 2 - 1. #(18 99) }
	} do: [ :row |
		| marker |
		marker := '82061b' , (GtsHex encode: (row first asByteArrayOfSize: 8)).
		self assert: [ :v | close , marker ] finds: { row last. row last. row last } ].
	self assert: [ :v | close , '820600' ] finds: #( #(7 3) #(7 3) #(7 3) ).
	self
		assert: [ :v | (self fileAt: v type: '08f5f4' content: self blob storage: '8101' payload: '61') , '820600' ]
		finds: #( #(7 10) #(7 8) #(7 8) )
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testACertificationStandsBetweenItsHeaderAndItsCommit [
	"P11 1.1: the statement is judged against the offset of the carrier header, and the commit must be the one item after the frame."
	| before carrier tail |
	before := self headerAt: 3.
	carrier := [ :length |
		| statement rows header frame commit |
		rows := { { 1. ByteArray new: 64 } }.
		statement := GtsCborWriter encode: { 'gts2 certification'. 1. 1. ByteArray new: 32. 'purpose'. 1. #(1). length. rows. rows }.
		header := self headerAt: 3.
		frame := self longFrameAfter: (self headerIdentifier: header) type: '14f4f4' content: '80'
			payload: (GtsCborWriter encode: { statement. { #[1] }. #(1). #() }).
		commit := self commitAfter: { self headerIdentifier: header. self identifierOf: frame }.
		{ header , frame. commit } ].
	tail := '820900'.
	{
		{ (carrier value: 11) first , (carrier value: 11) last. nil }.
		{ (carrier value: 12) first , (carrier value: 12) last. #(7 9) }.
		{ (carrier value: 11) first. #(7 10) }.
		{ (carrier value: 11) first , (carrier value: 11) last , tail. #(7 10) }
	} do: [ :row |
		#( 'whole' 'forward' ) do: [ :access |
			| found |
			found := (((self segmentsIn: before , row first access: access) second at: 17) first at: 11)
				reject: [ :finding | #(17 42) includes: finding first ].
			self
				assert: (found collect: [ :finding | { finding first. finding second second } ]) asArray
				equals: (row last ifNil: [ #() ] ifNotNil: [ :finding | { finding } ]) ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testASealedFrameIsCheckedOverItsStoredBytes [
	"P8 7.2 step 1 and P7 R5 to R7: the payload check of the container takes the stored bytes, whatever form or codec the storage names. A failed check stands beside a violation of the envelope and before the storage rule of P8-19, which is then not judged."
	| sealed codec damaged |
	sealed := '8300005820' , (String new: 64 withAll: $0).
	codec := [ :code | '8302' , code , '50' , ((self hash: (GtsHex decode: '81' , code , '61') as: 'gts2 stored') first: 32) ].
	damaged := [ :v :storage |
		| header frame |
		header := self headerAt: v.
		frame := self frameAfter: (self headerIdentifier: header) type: '12f5f4' content: sealed storage: storage payload: '61'.
		header , (frame copyReplaceAll: '4161' with: '4162') ].
	{
		{ '8101'. #(7 6). #(7 6). #(7 6) }.
		{ '820400'. #(7 7). #(7 7). #(7 10) }.
		{ '820300'. #(7 10). #(7 10). #(7 10) }.
		{ codec value: '01'. #(7 10). #(7 10). #(7 10) }.
		{ codec value: '02'. #(7 7). #(7 7). #(7 10) }
	} do: [ :row |
		self
			assert: [ :v | self fileAt: v type: '12f5f4' content: sealed storage: row first payload: '61' ]
			finds: { row second. row third. row fourth }.
		#( 'whole' 'forward' ) do: [ :access |
			2 to: 4 do: [ :v |
				| intact frame reason expected |
				intact := self fileAt: v type: '12f5f4' content: sealed storage: row first payload: '61'.
				self assert: (((self segmentsIn: intact access: access) first at: 17) first at: 6) equals: #(1).
				frame := ((self segmentsIn: (damaged value: v value: row first) access: access) first at: 17) first.
				self assert: (frame at: 6) equals: #(2).
				reason := row at: v.
				expected := OrderedCollection new.
				"A tag of version 3 in a segment of version 2 breaks the envelope (P1 2.7), so its finding stands too."
				(reason = #(7 7) or: [ v = 2 and: [ row first = '820300' ] ]) ifTrue: [ expected add: 7 ].
				((row first beginsWith: '83') and: [ reason ~= #(7 7) ]) ifTrue: [ expected add: 14 ].
				expected add: 13.
				self
					assert: ((frame at: 11) collect: [ :finding | finding first ] as: Array)
					equals: (expected , #(17)) asArray ] ] ].
	"Storage outside its grammar leaves the payload damaged at step 0 of P1 5.4, whatever its tag and codec are worth."
	{
		{ '83030000'. #(7 10). #(7 5). #(7 5) }.
		{ '83020940'. #(7 7). #(7 7). #(7 5) }
	} do: [ :row |
		| file |
		file := [ :v | self fileAt: v type: '12f5f4' content: sealed storage: row first payload: '61' ].
		self assert: file finds: { row second. row third. row fourth }.
		#( 'whole' 'forward' ) do: [ :access |
			2 to: 4 do: [ :v |
				self assert: (((self segmentsIn: (file value: v) access: access) first at: 17) first at: 6) equals: #(2) ] ] ].
	"Every such item counts in unopened_sealed, in a segment of any version and under any opener (P7 1.3), for a reader that holds the type."
	{
		{ self headerAt: 1. 3. 100. #(2 0 2 0) }.
		{ self headerAt: 3. 3. 100. #(2 0 2 0) }.
		{ self headerAt: 3. 3. 2. #(2 0 1 0) }.
		{ self headerAt: 3 algorithm: '07' canonical: '8101'. 3. 100. #(2 0 2 0) }.
		{ self headerAt: 4 algorithm: '07' canonical: '8101'. 3. 100. #(2 0 2 0) }.
		{ self headerAt: 3. 1. 100. #(1 0) }
	} do: [ :row |
		| first file |
		first := self frameAfter: (self headerIdentifier: row first) type: '12f5f4' content: sealed storage: '8101' payload: '61'.
		file := row first , first , (self frameAfter: (self identifierOf: first) type: '12f4f4' content: sealed storage: '820400' payload: '61').
		#( 'whole' 'forward' ) do: [ :access |
			| read |
			read := GtsV2ContentRead on: (GtsHex decode: file).
			read capacity: (GtsV2ReadCapacity fromDictionary: (Dictionary new
				at: 'access' put: access;
				at: 'items_per_read' put: row third;
				yourself)).
			self assert: ((read readers: 2 registryVersion: row second; result) seventh at: 5) equals: row fourth ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testARecipientEntryOfAnUnknownSuiteIsStillTheEntryBefore [
	"P8-59 and P8-57: in a segment of version 4 no rule of P8 9.3 is judged on a recipient entry of an unknown suite, and the entry after it is still compared with it."
	| filled file |
	filled := [ :size :value | (ByteArray new: size) atAllPut: value; yourself ].
	file := [ :v :suites |
		| header recipients keys |
		header := self headerAt: v.
		recipients := suites with: #(5 3) collect: [ :suite :recipient |
			{ suite. filled value: 32 value: recipient. filled value: 32 value: 7. filled value: 1120 value: 0. filled value: 48 value: 0 } ].
		keys := self
			longFrameAfter: (self headerIdentifier: header)
			type: '11f4f4'
			content: '820102'
			payload: (GtsCborWriter encode: { { { filled value: 32 value: 7. 1. #[] } }. recipients }).
		header , keys , (self
			longFrameAfter: (self identifierOf: keys)
			type: '12f5f4'
			content: '8300015820' , (String new: 64 withAll: $0)
			payload: (filled value: 17 value: 0)) ].
	#(
		#( #(1 1) #( #(7 8) ) #( #(7 8) ) )
		#( #(2 1) #( #(7 7) ) #( #(7 8) ) )
		#( #(1 2) #( #(7 7) ) #() )
	) do: [ :row |
		#( 'whole' 'forward' ) do: [ :access |
			#(3 4) do: [ :v |
				| keys |
				keys := ((self segmentsIn: (file value: v value: row first) access: access) first at: 17) first.
				self
					assert: (((keys at: 11) select: [ :finding | finding first = 7 ])
						collect: [ :finding | { finding first. finding second second } ]) asArray
					equals: (row at: v - 1) ] ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testASealedSegmentClaimsNoCanonicalFormAndHoldsNoIndex [
	"P8-28 and P1 2.6: a sealed frame anywhere in a segment of any version makes a canonical field of any form a violation of the header, at position 0, and each clear closing index malformed, without a finding of the claims of the index. An index whose envelope is malformed keeps that one malformed value (P1-9). The finding of the header is no canonical difference: with a header of the canonical form the first difference is the first frame that is not folded (P7-41)."
	| fileWith digest read |
	digest := '5820' , (String new: 64 withAll: $0).
	fileWith := [ :v :canonical :sealed :content |
		| header index |
		header := self headerAt: v algorithm: '01' canonical: canonical.
		index := self frameAfter: (self headerIdentifier: header) type: '0ff4f4' content: content storage: '8101' payload: '80'.
		header , index , (sealed
			ifTrue: [ self
				frameAfter: (self identifierOf: index)
				type: '12f5f4'
				content: '8300005820' , (String new: 64 withAll: $0)
				storage: '8101'
				payload: '61' ]
			ifFalse: [ '' ]) ].
	{
		{ 1. '820201'. true. #( #(2 0) ). #( #(2 10) ). '8200' , digest }.
		{ 2. '820201'. true. #( #(2 0) ). #( #(2 10) ). '8200' , digest }.
		{ 3. '820201'. true. #( #(2 0) ). #( #(2 10) ). '8200' , digest }.
		{ 3. '820201'. true. #( #(2 0) ). #( #(2 4) ). '820000' }.
		{ 4. '820207'. true. #( #(2 0) ). #( #(2 10) ). '8200' , digest }.
		{ 3. '8101'. true. #(). #( #(2 10) ). '8200' , digest }.
		{ 3. '820201'. false. #(). #( #(2 5) ). '8200' , digest }
	} do: [ :row |
		#( 'whole' 'forward' ) do: [ :access |
			| segment index |
			segment := (self segmentsIn: (fileWith value: row first value: row second value: row third value: row last) access: access) first.
			self
				assert: (((segment at: 18) select: [ :finding | finding first = 7 ]) collect: [ :finding | finding fourth ]) asArray
				equals: row fourth.
			index := (segment at: 17) first.
			self
				assert: (((index at: 11) select: [ :finding | #(7 18) includes: finding first ]) collect: [ :finding | finding second ]) asArray
				equals: row fifth.
			self assert: (index at: 9) equals: #(3 2) ] ].
	read := (self
		segmentsIn: (self headerAt: 3 algorithm: '01' canonical: '820201') , (self
			frameAfter: (self headerIdentifier: (self headerAt: 3 algorithm: '01' canonical: '820201'))
			type: '12f5f4'
			content: '8300005820' , (String new: 64 withAll: $0)
			storage: '8101'
			payload: '61')
		access: 'whole') first.
	self assert: (read at: 15) fifth equals: #(2 #(2 1)).
	self assert: ((read at: 18) noneSatisfy: [ :finding | finding first = 27 ]).
	self assert: (((read at: 17) first at: 11) anySatisfy: [ :finding | finding first = 27 ])
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAViolationBeforeAnItemThatIsTooDeepStandsInPlaceOfTheRefusal [
	"P1 6.3a, SHALLOW FINDINGS: an item of the payload that the bytes before the item at depth 1025 refuse keeps its finding, and the payload stays verified. A violation after that item is never judged. The shape of the content record is a field rule of the envelope (P1 3.1), whose finding stands beside the refusal."
	| nested |
	nested := [ :depth | (String new: depth - 1 * 2 withAll: $1) copyReplaceAll: '11' with: '81' ].
	#(
		('01f5f4' '80' '8202' 1024 '' #(#(7 5) #(20 100)))
		('0ff4f4' '80' '8202' 1024 '' #(#(7 5) #(20 100)))
		('15f4f4' '80' '8202' 1024 '' #(#(7 5) #(20 100)))
		('1819f4f4' '80' '8202' 1024 '' #(#(7 5) #(20 100)))
		('13f4f4' '8101' '8202' 1024 '' #(#(7 5) #(20 100)))
		('13f4f4' '80' '8202a180' 1024 '' #(#(7 4)))
		('13f4f4' '80' '8202c1' 1023 '' #(#(7 4)))
		('13f4f4' '80' '820282f6' 1023 '' #(#(7 4)))
		('13f4f4' '80' '820282' 1023 'f6' #(#(20 100)))
		('13f4f4' '80' '8202' 1024 '' #(#(20 100))) ) do: [ :row |
		| header file body |
		header := self headerAt: 3.
		body := GtsHex decode: (row at: 3) , (nested value: (row at: 4)) , '80' , (row at: 5).
		file := header , (self
			longFrameAfter: (self headerIdentifier: header) type: row first content: row second payload: body).
		#( 'whole' 'forward' ) do: [ :access |
			self assert: (self findingsIn: file access: access) equals: row last.
			self
				assert: ((((self segmentsIn: file access: access) first at: 17) first at: 6) asArray)
				equals: (row last last first = 7 ifTrue: [ #(1) ] ifFalse: [ #(3 2) ]) ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAnOpenedTermsFrameThatIsTooDeepReservesItsIds [
	"P8 6.7 and P3 2.1: a sealed frame has an inner frame once its inner payload has verified, so an inner terms frame refused for its depth reserves its ids. The block of a later kind is no failure before the item at depth 1025."
	| secret keyId header keys body inner plain associated extracted commitment cipher sealed |
	secret := ByteArray new: 32 withAll: 5.
	keyId := ByteArray new: 32 withAll: 7.
	header := self headerAt: 4.
	keys := self
		frameAfter: (self headerIdentifier: header)
		type: '11f4f4'
		content: '820100'
		storage: '8101'
		payload: '8281835820' , (GtsHex encode: keyId) , '014080'.
	body := #[130 129 130 9] , (ByteArray new: 1021 withAll: 129) , #[128 128].
	inner := #[134 1] , (GtsHex decode: '84008182010102' , '01') , (GtsCborWriter encode: body size)
		, (GtsCborWriter encode: (GtsBlake3 deriveWith: 'gts2 payload' bytes: body)) , #[129 1] , (GtsCborWriter encode: body).
	plain := inner , (ByteArray new: (GtsV2SealedTyped padme: inner size) - inner size).
	associated := GtsCborWriter encode: { GtsHex decode: (self headerIdentifier: header). keyId. #[]. 0. 1 }.
	extracted := GtsV2SealedHash hkdfExtractSalt: (ByteArray new: 32) input: secret.
	commitment := GtsV2SealedHash
		hmacSha256Key: (GtsV2SealedHash hkdfExpand: extracted info: #[130 1 2] length: 32)
		message: associated , plain.
	cipher := GtsV2AesGcmSiv
		encrypt: plain
		key: (GtsV2SealedHash hkdfExpand: extracted info: #[130 1 1] length: 32)
		nonce: (commitment first: 12)
		additionalData: associated.
	sealed := self
		longFrameAfter: (self identifierOf: keys)
		type: '12f5f4'
		content: '8300015820' , (GtsHex encode: commitment)
		payload: cipher.
	#( #('00' #(3 2)) #('01' #(1)) ) do: [ :row |
		| file |
		file := header , keys , sealed , (self
			frameAfter: (self identifierOf: sealed)
			type: '01f5f4'
			content: '84' , row first , '818201010201'
			storage: '8101'
			payload: '828184018100810343613a6280').
		#( 'whole' 'forward' ) do: [ :access |
			| read frames |
			read := GtsV2ContentRead on: (GtsHex decode: file).
			read capacity: (GtsV2ReadCapacity fromDictionary: (Dictionary new at: 'access' put: access; yourself)).
			read sealingSegmentKeys: { { keyId. secret } } recipientKeys: #().
			frames := ((read readers: 2 registryVersion: 3; result) seventh at: 2) first at: 17.
			self assert: (frames second at: 9) equals: #(3 7).
			self assert: (frames third at: 9) equals: row second ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testACommitNamesAStateOnlyAfterFramesThatFoldOrHoldNoContent [
	"P3 7.2, clause (3): a commit names a state when each ordinary frame before it is linked or healed and is folded or not_content. A keys frame whose payload is damaged and an ordinary parity frame whose link is broken each leave the state unavailable. The access forward judges no reference of a binding (P7 3.7)."
	| header identifier zero keys parity snapshot |
	zero := String new: 64 withAll: $0.
	header := self headerAt: 3.
	identifier := self headerIdentifier: header.
	keys := self
		frameAfter: identifier
		type: '11f4f4'
		content: '820100'
		storage: '8101'
		payload: '8281835820' , (String new: 64 withAll: $7) , '014080'.
	parity := [ :predecessor | self
		frameAfter: predecessor
		type: '10f4f4'
		content: '850200015820' , zero , '5820' , zero
		storage: '8101'
		payload: '61' ].
	snapshot := [ :role | self frameAfter: identifier type: '13f4f4' content: '80' storage: '8101' payload: '82' , role , '80' ].
	{
		(keys copyReplaceAll: '0140805820' with: '0140815820') -> #( #(19 88) ).
		(parity value: identifier) -> #().
		(parity value: zero) -> #( #(19 88) ).
		(snapshot value: '02') -> #().
		(snapshot value: '09') -> #( #(19 88) )
	} do: [ :row |
		| commit terms file |
		commit := self commitAfter: { identifier. self identifierOf: row key }.
		terms := self
			frameAfter: (self identifierOf: commit)
			type: '01f5f4'
			content: '8400818201010201'
			storage: '8101'
			payload: '828184018100810343613a6280'.
		file := header , row key , commit , terms , (self
			frameAfter: (self identifierOf: terms)
			type: '06f5f4'
			content: '8101'
			storage: '8101'
			payload: '81828201008203' , '5820' , (self identifierOf: commit)).
		#( 'whole' 'forward' ) do: [ :access |
			self
				assert: ((self findingsIn: file access: access) select: [ :finding | finding first = 19 ])
				equals: (access = 'whole' ifTrue: [ row value ] ifFalse: [ #() ]) ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAnIndexAfterAStopReadsAnUnknownValueAsAValue [
	"P5 4.3 and P1 2.7: an index after a frame that stopped the fold is checked whatever values it holds, so a frame type or a graph kind of a later version leaves its claims compared and a fault after it malformed. The access forward compares no directory (P7 3.7, R19)."
	| zero header stop tail |
	zero := '5820' , (String new: 64 withAll: $0).
	tail := '8400000080' , zero.
	header := self headerAt: 4.
	stop := self frameAfter: (self headerIdentifier: header) type: '1863f5f4' content: '80' storage: '8101' payload: ''.
	{
		'868182181b0180' , tail , '810180' -> #( #(18 17) #(18 18) #(18 22) ).
		'86808182820341aa80' , tail , '810180' -> #( #(18 17) #(18 18) #(18 22) ).
		'868182181b0180' , tail , '810980' -> #( #(7 7) ).
		'868182000180' , tail , '810180' -> #( #(7 7) )
	} do: [ :row |
		| file |
		file := header , stop , (self
			frameAfter: (self identifierOf: stop)
			type: '0ff4f4'
			content: '8200' , zero
			storage: '8101'
			payload: row key).
		self assert: (self findingsIn: file access: 'whole') equals: #( #(6 nil) ) , row value.
		self
			assert: (self findingsIn: file access: 'forward')
			equals: #( #(6 nil) ) , (row value reject: [ :finding | finding last = 22 ]) ]
]
