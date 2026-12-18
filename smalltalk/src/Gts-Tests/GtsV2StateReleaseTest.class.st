"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateReleaseTest,
	#superclass : #TestCase,
	#category : #'Gts-Tests'
}

{ #category : #private }
GtsV2StateReleaseTest >> pair [
	^ STONJSON fromString: '/workspace/vectors/v2/P12/working-state-handoff/pair.json' asFileReference contents
]

{ #category : #private }
GtsV2StateReleaseTest >> pinOf: value [
	^ GtsV2StatePin digest: (GtsHex decode: value first second) length: value last
]

{ #category : #private }
GtsV2StateReleaseTest >> bytesOf: case [
	^ ('/workspace/vectors/v2/P12/working-state-handoff/', (case at: 'input_file')) asFileReference
		binaryReadStreamDo: [ :stream | stream upToEnd ]
]

{ #category : #private }
GtsV2StateReleaseTest >> admissionOf: case ledger: ledger [
	| pageKey |
	pageKey := case at: 'external_page_key'.
	^ GtsV2StateFileAdmission
		release: (GtsHex decode: (case at: 'release')) length: (case at: 'length')
		immutableLength: (case at: 'immutable_length')
		segmentKey: ((case at: 'external_segment_key') collect: [ :each | GtsHex decode: each ])
		pageKey: (GtsV2StateProtection keyId: (GtsHex decode: pageKey first) secret: (GtsHex decode: pageKey last) ledger: ledger)
		epoch: (case at: 'epoch') generation: (case at: 'generation')
		predecessor: ((case at: 'predecessor') collect: [ :each | self pinOf: each ])
		assets: ((case at: 'assets') associations collect: [ :each | each key -> (self pinOf: each value) ])
		slots: ((case at: 'slots') collect: [ :slot |
			GtsV2StateSlotListing
				offset: (slot at: 'offset') length: (slot at: 'length')
				identifier: (GtsHex decode: (slot at: 'identifier')) generation: (slot at: 'generation') ])
		terminalCommit: (GtsHex decode: (case at: 'terminal_commit'))
		selectedImage: (self pinOf: (case at: 'selected_image')) manifest: (self pinOf: (case at: 'manifest'))
		namespace: 'urn:handoff:'
]

{ #category : #private }
GtsV2StateReleaseTest >> trust [
	| key held |
	key := '/workspace/vectors/v2/P12/validator.bin' asFileReference binaryReadStreamDo: [ :stream | stream upToEnd ].
	held := GtsV2StateHeldKey algorithm: 2 publicKey: key.
	self assert: (GtsHex encode: held keyId) equals: (self pair at: 'publisher_key_id').
	^ GtsV2StateTrust key: held trusted: { held keyId }
]

{ #category : #private }
GtsV2StateReleaseTest >> sourceCase [
	^ (self pair at: 'cases') first
]

{ #category : #private }
GtsV2StateReleaseTest >> admit: admission raw: raw trust: trust view: view work: work [
	^ GtsV2StateRelease
		admit: raw admission: admission trust: trust view: view
		capacity: GtsV2ReadCapacity default work: work
]

{ #category : #private }
GtsV2StateReleaseTest >> admitSourceView: view [
	| case work |
	case := self sourceCase.
	work := GtsV2StateWork limits: GtsV2StateLimits default.
	^ { self admit: (self admissionOf: case ledger: GtsV2StateCountingLedger new) raw: (self bytesOf: case) trust: self trust view: view work: work. work }
]

{ #category : #tests }
GtsV2StateReleaseTest >> testSignedReleaseResolvesEveryAdmittedAssetAndChargesTheBodies [
	| case admission result release work |
	case := self sourceCase.
	admission := self admissionOf: case ledger: GtsV2StateCountingLedger new.
	result := self admitSourceView: GtsV2StateView unrestricted.
	release := result first.
	work := result last.
	self assert: release completeness equals: #verified.
	self assert: release tailIndexesOnly.
	"The initial image is also the frozen image, so two names resolve to one pin."
	self assert: release assets size equals: (admission assets collect: [ :each | each value ]) asSet size.
	admission assets do: [ :each |
		self assert: (release assets at: each value) size equals: each value length.
		self assert: (GtsV2StatePin of: (release assets at: each value)) equals: each value ].
	self assert: (work totals at: #inputBytes) equals: admission immutableLength.
	self assert: (work totals at: #references) equals: admission assets size.
	self
		assert: (work totals at: #decodedBytes)
		equals: (admission assets inject: 0 into: [ :sum :each | sum + each value length ]).
	self assert: (work totals at: #bytesHashed) equals: (work totals at: #decodedBytes).
	self assert: (work totals at: #cryptographicOperations) equals: admission assets size
]

{ #category : #tests }
GtsV2StateReleaseTest >> testAnAssetThatTheViewWithholdsIsReportedByItsCauseInOrder [
	| admission digest |
	admission := self admissionOf: self sourceCase ledger: GtsV2StateCountingLedger new.
	digest := [ :name | (admission asset: name) digest ].
	self
		assert: (self admitSourceView: (GtsV2StateView hidden: { digest value: 'schema' } omitted: #() denied: #())) first completeness
		equals: #opaque.
	self
		assert: (self admitSourceView: (GtsV2StateView hidden: #() omitted: { digest value: 'layout' } denied: { digest value: 'initial' })) first completeness
		equals: #unavailable.
	self
		assert: (self admitSourceView: (GtsV2StateView hidden: { digest value: 'schema' } omitted: { digest value: 'layout' } denied: { digest value: 'initial' })) first completeness
		equals: #opaque.
	self
		assert: (self admitSourceView: (GtsV2StateView hidden: #() omitted: { digest value: 'layout' } denied: #())) first completeness
		equals: #incomplete.
	self assert: (self admitSourceView: (GtsV2StateView hidden: { digest value: 'schema' } omitted: #() denied: #())) first assets size equals: (admission assets collect: [ :each | each value ]) asSet size - 1
]

{ #category : #tests }
GtsV2StateReleaseTest >> testReleaseIsRefusedForAnotherIdentifierAnUntrustedKeyOrAMisstatedAsset [
	| case work admission raw trust |
	case := self sourceCase.
	raw := self bytesOf: case.
	trust := self trust.
	admission := self admissionOf: case ledger: GtsV2StateCountingLedger new.
	"The release identifier is the caller's, never the file's."
	case := case copy.
	case at: 'release' put: (GtsHex encode: (ByteArray new: 32 withAll: 7)).
	self
		should: [ self admit: (self admissionOf: case ledger: GtsV2StateCountingLedger new) raw: raw trust: trust view: GtsV2StateView unrestricted work: (GtsV2StateWork limits: GtsV2StateLimits default) ]
		raise: GtsV2StateInvalid.
	"A key that is held but not trusted authenticates nothing."
	self
		should: [ self admit: admission raw: raw
			trust: (GtsV2StateTrust key: trust key trusted: { ByteArray new: 32 withAll: 7 })
			view: GtsV2StateView unrestricted work: (GtsV2StateWork limits: GtsV2StateLimits default) ]
		raise: GtsV2StateInvalid.
	"An asset whose size differs from its pin."
	case := self sourceCase copy.
	case at: 'assets' put: (case at: 'assets') copy.
	(case at: 'assets') at: 'schema' put: { ((case at: 'assets') at: 'schema') first. 53 }.
	self
		should: [ self admit: (self admissionOf: case ledger: GtsV2StateCountingLedger new) raw: raw trust: trust view: GtsV2StateView unrestricted work: (GtsV2StateWork limits: GtsV2StateLimits default) ]
		raise: GtsV2StateInvalid.
	"A prefix that the file does not contain."
	work := GtsV2StateWork limits: GtsV2StateLimits default.
	self
		should: [ self admit: admission raw: (raw copyFrom: 1 to: 100) trust: trust view: GtsV2StateView unrestricted work: work ]
		raise: GtsV2StateInvalid
]

{ #category : #tests }
GtsV2StateReleaseTest >> testAChargeBeyondItsCeilingRefusesTheAdmission [
	| case |
	case := self sourceCase.
	self
		should: [ self admit: (self admissionOf: case ledger: GtsV2StateCountingLedger new) raw: (self bytesOf: case)
			trust: self trust view: GtsV2StateView unrestricted
			work: (GtsV2StateWork limits: (GtsV2StateLimits default at: #inputBytes put: 12344)) ]
		raise: GtsV2StateCapacity.
	self
		should: [ self admit: (self admissionOf: case ledger: GtsV2StateCountingLedger new) raw: (self bytesOf: case)
			trust: self trust view: GtsV2StateView unrestricted
			work: (GtsV2StateWork limits: (GtsV2StateLimits default at: #references put: 7)) ]
		raise: GtsV2StateCapacity
]

{ #category : #tests }
GtsV2StateReleaseTest >> testFreezeOfTheSourceMatchesThePinsTheSuccessorAdmits [
	"The image and manifest that a freeze of the source writes are the ones the pair names, byte for byte by their pins."
	| case pair admission result release layout disk work blobs |
	pair := self pair.
	case := (pair at: 'cases') at: 1.
	admission := self admissionOf: case ledger: GtsV2StateCountingLedger new.
	result := self admitSourceView: GtsV2StateView unrestricted.
	release := result first.
	work := result last.
	layout := release
		layoutOf: admission definition: (admission asset: 'definition') key: admission pageKey
		revision: 2 predecessor: admission predecessor maxElements: 128
		debit: [ :resource :count | resource = 'fields' ifTrue: [ work debit: #fields count: count ] ].
	self assert: (work totals at: #fields) equals: 2.
	disk := GtsV2StateDisk on: (self bytesOf: case).
	blobs := GtsV2StatePublication
		freezeBlobs: disk layout: layout
		meter: (GtsV2StateMeter read: 1048576 write: 1048576 hashed: 16777216 crypto: 1024).
	self assert: (GtsV2StatePin of: blobs first) equals: admission selectedImage.
	self assert: (GtsV2StatePin of: blobs last) equals: admission manifest.
	self assert: admission selectedImage equals: (self pinOf: ((((pair at: 'cases') at: 2) at: 'assets') at: 'frozen')).
	self assert: admission manifest equals: (self pinOf: ((((pair at: 'cases') at: 2) at: 'assets') at: 'manifest'))
]
