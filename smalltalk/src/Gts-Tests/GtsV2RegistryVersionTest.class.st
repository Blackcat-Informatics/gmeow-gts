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
GtsV2RegistryVersionTest >> assert: aBlock finds: expected [
	"The file that aBlock answers for the segment versions 2, 3 and 4 has the finding at the same place of expected, or none for nil."
	#( 'whole' 'forward' ) do: [ :access |
		expected withIndexDo: [ :finding :index |
			self
				assert: (self findingsIn: (aBlock value: index + 1) access: access)
				equals: (finding ifNil: [ #() ] ifNotNil: [ { finding } ]) ] ]
]

{ #category : #tests }
GtsV2RegistryVersionTest >> testAStorageFormIsUnknownOnlyAboveTheVersionOfTheReader [
	| codec |
	codec := '83020250' , ((self hash: #[129 2 97] as: 'gts2 stored') first: 32).
	{ '820400'. codec } do: [ :storage |
		self
			assert: [ :v | self fileAt: v type: '08f5f4' content: self blob storage: storage payload: '61' ]
			finds: #( #(7 7) #(7 7) #(5 1) ) ]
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
		finds: #( #(7 10) #(7 10) #(7 10) )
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
		finds: #( #(30 nil) #(30 nil) #(5 2) )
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
