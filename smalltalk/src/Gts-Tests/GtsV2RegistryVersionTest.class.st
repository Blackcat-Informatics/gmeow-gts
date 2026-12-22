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
GtsV2RegistryVersionTest >> fileAt: version type: type content: content storage: storage payload: payload [
	"A header and one linked frame. The type is the frame type with its two flags, all in hexadecimal."
	| body identity opener |
	body := GtsHex decode: payload.
	identity := type , content , (GtsHex encode: (ByteArray with: body size)) , '5820' , (self hash: body as: 'gts2 payload').
	opener := self hash: (GtsHex decode: (self headerAt: version)) as: 'gts2 header'.
	^ (self headerAt: version) , '8b02' , identity , storage
		, (GtsHex encode: (ByteArray with: 64 + body size)) , payload
		, '5820' , (self hash: (GtsHex decode: '875820' , opener , identity) as: 'gts2 frame') , '80'
]

{ #category : #private }
GtsV2RegistryVersionTest >> findingsIn: file access: access [
	"A read by a reader of registry version 3 (P2-57 to P2-64). Answers the code and reason of each finding of the first segment, those of the version and the tail aside."
	| read segment found |
	read := GtsV2ContentRead on: (GtsHex decode: file).
	read capacity: (GtsV2ReadCapacity fromDictionary: (Dictionary new at: 'access' put: access; yourself)).
	segment := ((read readers: 2 registryVersion: 3; result) seventh at: 2) first.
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
