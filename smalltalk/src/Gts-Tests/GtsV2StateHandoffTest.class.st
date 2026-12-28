"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateHandoffTest,
	#superclass : #TestCase,
	#instVars : [ 'pair' ],
	#category : #'Gts-Tests'
}

{ #category : #private }
GtsV2StateHandoffTest >> directory [
	^ '/workspace/vectors/v2/P12/working-state-handoff/'
]

{ #category : #private }
GtsV2StateHandoffTest >> pair [
	^ pair ifNil: [ pair := STONJSON fromString: (self directory , 'pair.json') asFileReference contents ]
]

{ #category : #private }
GtsV2StateHandoffTest >> controls [
	^ self pair at: 'controls'
]

{ #category : #private }
GtsV2StateHandoffTest >> pinOf: value [
	^ GtsV2StatePin digest: (GtsHex decode: value first second) length: value last
]

{ #category : #private }
GtsV2StateHandoffTest >> bytesOf: case [
	| raw |
	raw := (self directory , (case at: 'input_file')) asFileReference binaryReadStreamDo: [ :stream | stream upToEnd ].
	self assert: raw size equals: (case at: 'length').
	^ raw
]

{ #category : #private }
GtsV2StateHandoffTest >> admissionOf: case ledger: ledger [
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
GtsV2StateHandoffTest >> copyOf: admission pageKey: key assets: assets [
	^ GtsV2StateFileAdmission
		release: admission release length: admission length immutableLength: admission immutableLength
		segmentKey: admission segmentKey pageKey: key epoch: admission epoch generation: admission generation
		predecessor: admission predecessor assets: assets slots: admission slots
		terminalCommit: admission terminalCommit selectedImage: admission selectedImage manifest: admission manifest
		namespace: admission namespace
]

{ #category : #private }
GtsV2StateHandoffTest >> trust [
	| key held |
	key := '/workspace/vectors/v2/P12/validator.bin' asFileReference binaryReadStreamDo: [ :stream | stream upToEnd ].
	held := GtsV2StateHeldKey algorithm: 2 publicKey: key.
	self assert: (GtsHex encode: held keyId) equals: (self pair at: 'publisher_key_id').
	^ GtsV2StateTrust key: held trusted: { held keyId }
]

{ #category : #private }
GtsV2StateHandoffTest >> trustedHead [
	| witness |
	witness := self pair at: 'source_witness'.
	^ GtsV2StateHead
		instance: (GtsHex decode: witness first) epoch: (witness at: 2) generation: (witness at: 3)
		manifest: (self pinOf: witness last)
]

{ #category : #private }
GtsV2StateHandoffTest >> mapping [
	"The authorized mapping: the retained record is published as an asset, the draft is copied."
	^ { GtsV2StateFieldMap source: 1 target: 1 publish: 'record'. GtsV2StateFieldMap source: 2 target: 2 publish: nil }
]

{ #category : #private }
GtsV2StateHandoffTest >> history [
	"The synthetic invocation history of the fixture: invocation n of 1 through 14 sets one element of field 2 to the draft."
	^ [ :layout :state | | value |
		value := (layout fields at: 2) decode: state image at: 0.
		state decisions collect: [ :decision | | n |
			n := decision first.
			(n = 0 or: [ n >= 256 or: [ decision second ~= (ByteArray new: 32 withAll: n) ] ])
				ifTrue: [ GtsV2StateInvalid reason: 'invocation history' ].
			GtsCborWriter encode: {
				layout release. layout definition record. n - 1. ByteArray new: 32 withAll: n.
				ByteArray new: 32 withAll: 16r61. ByteArray new: 32 withAll: 16r62.
				{ 'changes'. { { 2. 0. { 2. value } } } } } ] ]
]

{ #category : #private }
GtsV2StateHandoffTest >> rewrite: label admission: next raw: raw [
	"{ admission. bodies } of the candidate with the one named edit. Every dependent record and pin is rebuilt."
	| release bodies definition migration manifest initial |
	release := GtsV2StateRelease
		admit: raw admission: next trust: self trust view: GtsV2StateView unrestricted
		capacity: GtsV2ReadCapacity default work: (GtsV2StateWork limits: GtsV2StateLimits default).
	self assert: release completeness equals: #verified.
	bodies := Dictionary new.
	next assets do: [ :each | bodies at: each key put: (release assets at: each value) ].
	definition := (GtsV2StateRecord decode: (bodies at: 'definition')) copy.
	migration := (GtsV2StateRecord decode: (bodies at: 'migration')) copy.
	self assert: (GtsCborWriter encode: definition) equals: (bodies at: 'definition').
	self assert: (GtsCborWriter encode: migration) equals: (bodies at: 'migration').
	label = 'substituted-manifest' ifTrue: [
		manifest := (bodies at: 'manifest') copy.
		self assert: (manifest copyFrom: 20 to: 22) equals: #[1 88 32].
		manifest replaceFrom: 23 to: 54 with: next release startingAt: 1.
		bodies at: 'manifest' put: manifest.
		migration at: 2 put: (GtsV2StatePin of: manifest) record ].
	label = 'skipped-epoch' ifTrue: [ definition at: 4 put: 9 ].
	label = 'wrong-instance' ifTrue: [ definition at: 3 put: (ByteArray new: 32 withAll: 16r42) ].
	label = 'changed-value' ifTrue: [
		initial := (bodies at: 'initial') copy.
		initial replaceFrom: initial size - 4 to: initial size with: 'other' asByteArray startingAt: 1.
		bodies at: 'initial' put: initial.
		definition at: 7 put: (GtsV2StatePin of: initial) record.
		migration at: 3 put: (GtsV2StatePin of: initial) record ].
	(label = 'substituted-manifest' or: [ label = 'changed-value' ])
		ifTrue: [ bodies at: 'migration' put: (GtsCborWriter encode: migration) ].
	definition at: 10 put: { 2. (GtsV2StatePin of: (bodies at: 'migration')) record }.
	bodies at: 'definition' put: (GtsCborWriter encode: definition).
	^ {
		self
			copyOf: next pageKey: next pageKey
			assets: (next assets collect: [ :each | each key -> (GtsV2StatePin of: (bodies at: each key)) ]).
		bodies values }
]

{ #category : #private }
GtsV2StateHandoffTest >> scenario: label [
	"{ handoff result. extra outcomes } of the pair under the named control, or of the unedited pair for nil."
	| cases oldLedger old new head limits view mapping sourceBytes successorBytes sourceDisk successorDisk effects terms bodies
	  slot index verifier result extra |
	cases := self pair at: 'cases'.
	oldLedger := GtsV2StateCountingLedger new.
	label = 'lost-ledger' ifTrue: [ oldLedger exhaust ].
	old := self admissionOf: cases first ledger: oldLedger.
	new := self admissionOf: cases last ledger: GtsV2StateCountingLedger new.
	head := self trustedHead.
	limits := GtsV2StateLimits default.
	view := GtsV2StateView unrestricted.
	mapping := self mapping.
	effects := 0.
	sourceBytes := self bytesOf: cases first.
	successorBytes := self bytesOf: cases last.
	bodies := nil.
	('substituted-manifest skipped-epoch wrong-instance changed-value' substrings includes: label) ifTrue: [
		| rewritten |
		rewritten := self rewrite: label admission: new raw: successorBytes.
		bodies := rewritten last.
		new := rewritten first ].
	label = 'stale' ifTrue: [
		head := GtsV2StateHead instance: head instance epoch: head epoch generation: 15 manifest: head manifest ].
	label = 'behind' ifTrue: [
		head := GtsV2StateHead instance: head instance epoch: head epoch generation: 13 manifest: head manifest ].
	label = 'unwitnessed' ifTrue: [ head := nil ].
	label = 'hidden' ifTrue: [
		view := GtsV2StateView hidden: { (self pinOf: (self pair at: 'record')) digest } omitted: #() denied: #() ].
	label = 'missing' ifTrue: [
		view := GtsV2StateView hidden: #() omitted: { (self pinOf: (self pair at: 'record')) digest } denied: #() ].
	label = 'denied' ifTrue: [
		view := GtsV2StateView hidden: #() omitted: #() denied: { (self pinOf: (self pair at: 'record')) digest } ].
	label = 'missing-map' ifTrue: [ mapping := nil ].
	('bad-bank bad-decision' substrings includes: label) ifTrue: [
		slot := new slots at: (label = 'bad-bank' ifTrue: [ 3 ] ifFalse: [ 4 ]).
		index := slot offset + (slot length // 2) + 1.
		successorBytes at: index put: ((successorBytes at: index) bitXor: 1) ].
	label = 'reuse' ifTrue: [
		new := self
			copyOf: new
			pageKey: (GtsV2StateProtection keyId: new pageKey keyId secret: old pageKey secret ledger: new pageKey ledger)
			assets: new assets ].
	label = 'no-credit' ifTrue: [ limits := limits at: #cryptographicOperations put: 0 ].
	label = 'interrupted' ifTrue: [ effects := 1 ].
	sourceDisk := GtsV2StateDisk on: sourceBytes.
	sourceDisk denyBelow: old immutableLength.
	label = 'barrier' ifTrue: [ sourceDisk failBarrier: 1 ].
	successorDisk := GtsV2StateDisk on: successorBytes.
	terms := (GtsV2StateHandoffTerms trust: self trust head: head mapping: mapping history: self history)
		limits: limits;
		view: view;
		effects: effects;
		yourself.
	verifier := bodies
		ifNil: [ GtsV2StateHandoffVerifier source: (GtsV2StateHandoffFile storage: sourceDisk admission: old) candidate: (GtsV2StateHandoffFile storage: successorDisk admission: new) terms: terms ]
		ifNotNil: [
			GtsV2StateRewrittenVerifier
				source: (GtsV2StateHandoffFile storage: sourceDisk admission: old)
				candidate: (GtsV2StateHandoffFile storage: successorDisk admission: new)
				terms: terms
				original: (self admissionOf: cases last ledger: GtsV2StateCountingLedger new)
				bodies: bodies ].
	result := verifier verify.
	extra := Dictionary new.
	(label = 'certified' or: [ label = 'clone' ]) ifTrue: [
		self assert: result source equals: #current.
		self assert: result successorAdmitted.
		label = 'certified'
			ifTrue: [ extra := self attemptWriteIn: sourceDisk size: old length ]
			ifFalse: [ extra := self cloneOutcome: result admission: old ] ].
	^ { result. extra }
]

{ #category : #private }
GtsV2StateHandoffTest >> attemptWriteIn: disk size: size [
	"The outcome of a write at the first byte, which lies in the certified prefix, and the bytes that it changed."
	^ disk locked: true do: [ :file | | before outcome after |
		before := file snapshot: size.
		outcome := (file permittedAt: 0 size: 1)
			ifTrue: [ file write: #[255] at: 0. 'written' ]
			ifFalse: [ 'denied' ].
		after := file snapshot: size.
		Dictionary newFromPairs: {
			'write'. outcome.
			'changed_bytes'. ((1 to: size) count: [ :each | (before at: each) ~= (after at: each) ]) } ]
]

{ #category : #private }
GtsV2StateHandoffTest >> cloneOutcome: result admission: old [
	"A writable clone of the frozen image at epoch zero in a new instance with fresh keys and no migration."
	| image definitionPin definition fresh clone verdict |
	image := result frozen first.
	fresh := GtsV2StateProtection
		keyId: (ByteArray new: 32 withAll: 16r77) secret: (ByteArray new: 32 withAll: 16r78)
		ledger: GtsV2StateCountingLedger new.
	definitionPin := old asset: 'definition'.
	definition := (GtsV2StateRecord decode: (result sourceAssets at: definitionPin)) copy.
	definition at: 3 put: (ByteArray new: 32 withAll: 16r42).
	definition at: 4 put: 0.
	definition at: 7 put: (GtsV2StatePin of: image) record.
	definition at: 9 put: { 'private'. { 2. fresh keyId } }.
	definition at: 10 put: #(1).
	clone := GtsV2StateCloneCandidate
		definition: (GtsCborWriter encode: definition)
		sourceInstance: (GtsHex decode: (self pair at: 'instance'))
		predecessor: { definitionPin. GtsV2StatePin of: result frozen last }
		sourceKey: old pageKey frozen: image
		assets: (result sourceAssets copy at: (GtsV2StatePin of: image) put: image; yourself)
		key: fresh.
	verdict := GtsV2StateHandoffVerifier checkClone: clone work: (GtsV2StateWork limits: GtsV2StateLimits default).
	^ Dictionary newFromPairs: { 'clone'. verdict first asString. 'continuation'. verdict last }
]

{ #category : #private }
GtsV2StateHandoffTest >> text: value [
	^ value isSymbol ifTrue: [ value asString ] ifFalse: [ value ]
]

{ #category : #private }
GtsV2StateHandoffTest >> projection: label expected: expected [
	"The dimensions of the vector's result that the verifier decided, for the keys of expected. A dimension that was never decided is absent."
	| outcome r row missing |
	outcome := self scenario: label.
	r := outcome first.
	row := Dictionary new.
	#( #('source' #source) #('continuation' #continuation) #('mapping' #mapping) #('record' #completeness)
		#('key_rotation' #keyRotation) #('initialization' #initialization) #('successor_freshness' #successorFreshness)
		#('selected_bank' #selectedBank) #('working_bytes_written' #workingBytesWritten)
		#('guest_invocations' #guestInvocations) #('source_admitted' #sourceAdmitted)
		#('successor_admitted' #successorAdmitted) #('export' #export) #('status' #status)
		#('key_uses' #keyUses) #('dependent_effects' #dependentEffects) ) do: [ :each | | value |
		value := r perform: each last.
		value ifNotNil: [ row at: each first put: (self text: value) ] ].
	r capacity ifNotNil: [ :capacity | row at: 'requested' put: capacity value ].
	r frozen
		ifNotNil: [ :blobs | row at: 'image' put: (GtsHex encode: blobs first) ]
		ifNil: [ r status = #capacity ifTrue: [ row at: 'image' put: nil ] ].
	outcome last keysAndValuesDo: [ :key :value | row at: key put: value ].
	missing := expected keys reject: [ :key | row includesKey: key ].
	self assert: missing isEmpty description: (label printString , ': checks never decided: ' , missing printString).
	^ expected keys asArray collect: [ :key | key -> (row at: key ifAbsent: [ nil ]) ]
]

{ #category : #private }
GtsV2StateHandoffTest >> mismatchesAmong: controls [
	"The labels of the controls whose decided outcome differs from the vector's, with the outcome."
	^ controls
		inject: OrderedCollection new
		into: [ :found :control | | actual expected |
			expected := control at: 'result'.
			actual := self projection: (control at: 'label') expected: expected.
			(actual allSatisfy: [ :each | (expected at: each key) = each value ])
				ifFalse: [ found add: (control at: 'label') -> actual ].
			found ]
]

{ #category : #tests }
GtsV2StateHandoffTest >> testThePairReproducesTheVectorResult [
	| expected actual |
	expected := self pair at: 'result'.
	actual := self projection: nil expected: expected.
	self assert: (actual allSatisfy: [ :each | (expected at: each key) = each value ]) description: actual printString
]

{ #category : #tests }
GtsV2StateHandoffTest >> testEveryControlThatEditsOnlyAuthorityOrBytesIsRefusedWithItsRecordedOutcome [
	"Every control of the vector but the four that rewrite the signed successor release."
	| rewritten controls mismatches |
	self assert: self controls size equals: 20.
	rewritten := #('substituted-manifest' 'skipped-epoch' 'wrong-instance' 'changed-value').
	controls := self controls reject: [ :control | rewritten includes: (control at: 'label') ].
	self assert: controls size equals: 16.
	mismatches := self mismatchesAmong: controls.
	self assert: mismatches isEmpty description: mismatches printString
]

{ #category : #tests }
GtsV2StateHandoffTest >> testEveryControlThatRewritesTheSuccessorReleaseIsRefusedAtItsCheck [
	"The rewritten release is judged without a signature, which no fixture of this engine can make; the controls fail at the lineage and mapping checks that follow the release admission."
	| rewritten controls mismatches |
	rewritten := #('substituted-manifest' 'skipped-epoch' 'wrong-instance' 'changed-value').
	controls := self controls select: [ :control | rewritten includes: (control at: 'label') ].
	self assert: controls size equals: 4.
	mismatches := self mismatchesAmong: controls.
	self assert: mismatches isEmpty description: mismatches printString
]
