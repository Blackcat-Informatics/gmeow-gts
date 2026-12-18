"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateWorkingFile,
	#superclass : #Object,
	#instVars : [ 'key', 'instance', 'epoch', 'migration', 'assets' ],
	#category : #'Gts-Tests'
}

{ #category : #'instance creation' }
GtsV2StateWorkingFile class >> key: protection [
	"A one-field, one-page definition of epoch zero, clear when protection is nil."
	^ self new setKey: protection
]

{ #category : #initialization }
GtsV2StateWorkingFile >> setKey: protection [
	key := protection.
	instance := ByteArray new: 32 withAll: 5.
	epoch := 0.
	migration := #(1).
	assets := Dictionary new
]

{ #category : #accessing }
GtsV2StateWorkingFile >> instance: bytes epoch: number migration: option [
	instance := bytes.
	epoch := number.
	migration := option
]

{ #category : #accessing }
GtsV2StateWorkingFile >> prefix [
	^ #[1 2 3 4 5 6 7 8 9 10]
]

{ #category : #accessing }
GtsV2StateWorkingFile >> release [
	^ ByteArray new: 32 withAll: 6
]

{ #category : #accessing }
GtsV2StateWorkingFile >> assets [
	^ assets
]

{ #category : #building }
GtsV2StateWorkingFile >> asset: body [
	| pin |
	pin := GtsV2StatePin of: body.
	assets at: pin put: body.
	^ pin
]

{ #category : #building }
GtsV2StateWorkingFile >> little: value [
	^ ((0 to: 7) collect: [ :index | (value bitShift: index * -8) bitAnd: 255 ]) asByteArray
]

{ #category : #building }
GtsV2StateWorkingFile >> definition [
	"Add the assets of the definition and answer the pin of the definition record."
	| schema placement initial protection |
	schema := self asset: (GtsCborWriter encode: { { 1. 'speed'. 'm/s'. 'uint'. 1. { 2. self little: 0 }. { 2. self little: 5 }. #(1) } }).
	placement := self asset: (GtsCborWriter encode: { { 1. 0. 8. 8. #(1) } }).
	initial := self asset: #[3].
	protection := key isNil ifTrue: [ #('clear' #(1)) ] ifFalse: [ { 'private'. { 2. key keyId } } ].
	^ self asset: (GtsCborWriter encode: {
		'gts2 state'. 1. instance. epoch. schema record. placement record. initial record. #(1). protection. migration })
]

{ #category : #building }
GtsV2StateWorkingFile >> admit: definition predecessor: predecessor [
	^ GtsV2StateLayout
		admitPrefix: self prefix release: self release definition: definition assets: assets
		maxElements: 16 key: key revision: 2 predecessor: predecessor debit: [ :resource :count | ]
]

{ #category : #building }
GtsV2StateWorkingFile >> admit [
	^ self admit: self definition predecessor: nil
]

{ #category : #building }
GtsV2StateWorkingFile >> admitWith: protection [
	"The layout of the definition read with another key, or none."
	^ GtsV2StateLayout
		admitPrefix: self prefix release: self release definition: self definition assets: assets
		maxElements: 16 key: protection revision: 2 predecessor: nil debit: [ :resource :count | ]
]

{ #category : #writing }
GtsV2StateWorkingFile >> meter [
	^ GtsV2StateMeter read: 1e9 write: 1e9 hashed: 1e9 crypto: 1e9
]

{ #category : #writing }
GtsV2StateWorkingFile >> page: value written: generation [
	^ (self little: generation), (ByteArray with: value)
]

{ #category : #writing }
GtsV2StateWorkingFile >> decision: layout generation: generation image: image invocation: invocation selection: selection ids: ids [
	"The revision 2 decision body: generation, image digest, invocation, request, digest of the selection and page identifiers, selection."
	| selectionBytes |
	selectionBytes := ByteArray with: selection.
	^ (self little: generation),
		(GtsBlake3 deriveWith: 'gts2 unit' bytes: image),
		invocation,
		(ByteArray new: 32 withAll: (generation = 0 ifTrue: [ 0 ] ifFalse: [ 8 ])),
		(GtsBlake3 deriveWith: 'gts2 unit' bytes: selectionBytes, (ids inject: #[] into: [ :joined :id | joined, id ])),
		selectionBytes
]

{ #category : #writing }
GtsV2StateWorkingFile >> file: layout pages: pageBytes decisions: specs [
	"The bytes of a working file. pageBytes holds the plaintext of the pages of bank 0 then those of bank 1. specs holds, for each bank, { generation. selection. invocation. image } for its decision or nil to leave a zeroed decision slot."
	| meter parts raw |
	meter := self meter.
	raw := WriteStream on: ByteArray new.
	raw nextPutAll: layout prefix; nextPutAll: GtsV2StateLayout header.
	parts := (0 to: 1) collect: [ :bank | | slots |
		slots := layout banks at: bank + 1.
		(pageBytes at: bank + 1) withIndexCollect: [ :clear :index |
			(slots at: index) prepare: clear key: layout key meter: meter salt: (ByteArray new: 32 withAll: index + bank) ] ].
	(0 to: 1) do: [ :bank | | slots spec decisionParts |
		slots := layout banks at: bank + 1.
		spec := specs at: bank + 1.
		decisionParts := spec
			ifNil: [ slots last prepare: (ByteArray new: slots last plainSize) key: layout key meter: meter salt: (ByteArray new: 32 withAll: 99) ]
			ifNotNil: [ | ids body |
				ids := (1 to: layout pages size) collect: [ :index |
					((parts at: ((spec second bitShift: (index - 1) negated) bitAnd: 1) + 1) at: index) last ].
				body := self decision: layout generation: spec first image: spec fourth invocation: spec third selection: spec second ids: ids.
				slots last prepare: body key: layout key meter: meter salt: (ByteArray new: 32 withAll: 77 + bank) ].
		(parts at: bank + 1) doWithIndex: [ :pageParts :index | raw nextPutAll: ((slots at: index) envelope: pageParts) ].
		raw nextPutAll: (slots last envelope: decisionParts) ].
	raw nextPutAll: layout terminal.
	^ raw contents
]
