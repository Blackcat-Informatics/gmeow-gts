"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateCrate,
	#superclass : #Object,
	#instVars : [ 'key', 'schema', 'placement', 'initial', 'pages', 'extra', 'leading', 'assets', 'previous', 'definition', 'manifest', 'release', 'prefix' ],
	#category : #'Gts-Tests'
}

{ #category : #'instance creation' }
GtsV2StateCrate class >> new [
	"The crate of the P12 index at epoch 1: a release that binds the definition, its predecessor and the migration, with a commit and a closing index."
	^ super new beCrate
]

{ #category : #initialization }
GtsV2StateCrate >> beCrate [
	schema := {
		{ 1. 'temperature'. '0.1 Cel'. 'int'. 32. { 2. self little: -32768 }. { 2. self little: 32767 }. #(1) }.
		{ 2. 'exposure'. 'min'. 'uint'. 32. { 2. self little: 0 }. { 2. self little: 65535 }. #(1) } }.
	placement := { { 1. 0. 16. 32. { 2. 1024 } }. { 2. 16. 16. 32. #(1) } }.
	initial := ByteArray new: 132.
	initial at: 31 put: 44.
	pages := #(64 68).
	extra := #().
	leading := #[]
]

{ #category : #initialization }
GtsV2StateCrate >> beStatus [
	"The status image of the P12 index: 1024 two-bit codes on one page."
	| codes |
	codes := GtsCborWriter encode: { { 0. 'off' }. { 1. 'on' }. { 3. 'lost' } }.
	extra := { codes }.
	schema := { { 1. 'status'. 'one'. 'enum'. 1024. { 2. self little: 0 }. { 2. self little: 3 }. { 2. (GtsV2StatePin of: codes) record } } }.
	placement := { { 1. 0. 2. 2. #(1) } }.
	initial := ByteArray new: 256.
	initial at: 65 put: 16rF3.
	pages := #(256)
]

{ #category : #accessing }
GtsV2StateCrate >> placement: rows [
	placement := rows
]

{ #category : #accessing }
GtsV2StateCrate >> key: protection [
	key := protection
]

{ #category : #accessing }
GtsV2StateCrate >> leading: bytes [
	"The segments that stand before the release."
	leading := bytes
]

{ #category : #accessing }
GtsV2StateCrate >> previous [
	"The pin of the definition of the preceding epoch."
	^ previous
]

{ #category : #private }
GtsV2StateCrate >> little: value [
	^ ((0 to: 7) collect: [ :index | (value bitShift: index * -8) bitAnd: 255 ]) asByteArray
]

{ #category : #private }
GtsV2StateCrate >> asset: record [
	| pin body |
	body := (record isKindOf: ByteArray) ifTrue: [ record ] ifFalse: [ GtsCborWriter encode: record ].
	pin := GtsV2StatePin of: body.
	assets add: pin -> body.
	^ pin record
]

{ #category : #private }
GtsV2StateCrate >> definitionAt: epoch protection: protection migration: migration [
	^ { 'gts2 state'. 1. ByteArray new: 32 withAll: 17. epoch. self asset: schema. self asset: placement. self asset: initial.
		pages. protection. migration }
]

{ #category : #building }
GtsV2StateCrate >> build [
	"Form the release: the terms that name its assets, one blob for each, their bindings, the commit and the closing index."
	| writer names bodies first migration protection read |
	assets := OrderedCollection new.
	extra do: [ :body | self asset: body ].
	first := self definitionAt: 0 protection: #('clear' #(1)) migration: #(1).
	previous := GtsV2StatePin parse: (self asset: first).
	manifest := GtsV2StatePin of: (GtsV2StatePublication
		frozenManifest: (ByteArray new: 32 withAll: 9) definition: previous instance: (first at: 3) epoch: 0
		schema: (GtsV2StatePin parse: (first at: 5)) placement: (GtsV2StatePin parse: (first at: 6))
		generation: 0 image: (GtsV2StatePin of: initial)).
	migration := self asset: { previous record. manifest record. first at: 7 }.
	protection := key ifNil: [ #('clear' #(1)) ] ifNotNil: [ { 'private'. { 2. key keyId } } ].
	definition := GtsV2StatePin parse: (self asset: (self definitionAt: 1 protection: protection migration: { 2. migration })).
	bodies := OrderedCollection new.
	assets do: [ :each | (bodies anySatisfy: [ :other | other key = each key ]) ifFalse: [ bodies add: each ] ].
	assets := bodies.
	names := ((97 to: 96 + assets size) collect: [ :code | code ]) asByteArray.
	writer := GtsV2SegmentWriter structural.
	writer appendType: 1 content: { 0. { { 1. names size } }. 2. 16 } payload: (GtsCborWriter encode: {
		{ { 1.
			(Array new: names size withAll: 6) at: 1 put: 0; yourself.
			(Array new: names size withAll: 1) at: 1 put: 7; yourself.
			'urn:x:' asByteArray, names } }.
		#() }).
	assets do: [ :each | writer appendType: 9 content: { each key digest. #(1) } payload: each value ].
	writer appendType: 6 content: { assets size } payload: (GtsCborWriter encode: (assets withIndexCollect: [ :each :index |
		{ { 1. index - 1 }. { 1. each key record first } } ]) asArray).
	writer commit.
	writer closeWithStructuralIndex.
	prefix := writer bytes.
	read := (GtsV2ContentRead on: prefix) readers: 1 registryVersion: 3; yourself.
	read result.
	release := (read wireReport lastValidCommitAt: 0) last
]

{ #category : #building }
GtsV2StateCrate >> admit [
	^ self admitWith: key
]

{ #category : #building }
GtsV2StateCrate >> admitWith: protection [
	"The layout of the built release under a key. Segments that stand before the release are the caller's to read, so only the release alone goes through the reader."
	| layout |
	self build.
	layout := GtsV2StateRelease
		admitLayout: prefix release: release definition: definition
		capacity: GtsV2ReadCapacity default maxElements: 4096 key: protection revision: 2
		predecessor: { previous. manifest }.
	leading isEmpty ifTrue: [ ^ layout ].
	^ GtsV2StateLayout
		admitPrefix: leading, prefix release: release definition: definition
		assets: (Dictionary newFrom: assets) maxElements: 4096 key: protection revision: 2
		predecessor: { previous. manifest } debit: [ :resource :count | ]
]
