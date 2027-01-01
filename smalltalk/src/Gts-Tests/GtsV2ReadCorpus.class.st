"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ReadCorpus,
	#superclass : #Object,
	#category : #'Gts-Tests'
}

{ #category : #running }
GtsV2ReadCorpus class >> root [
	^ '/workspace/vectors/v2/' asFileReference
]

{ #category : #running }
GtsV2ReadCorpus class >> entriesIn: part [
	"The descriptions of a part directory that hold cases, as { file name. description }, in name order."
	| files |
	files := ((self root / part) children select: [ :file | file extension = 'json' ])
		sorted: [ :a :b | a basename <= b basename ].
	^ files collect: [ :file | { file basename. file } ]
]

{ #category : #running }
GtsV2ReadCorpus class >> casesOf: aFileReference [
	| description |
	description := [ STONJSON fromString: aFileReference contents ] on: Error do: [ ^ #() ].
	description isDictionary ifFalse: [ ^ #() ].
	^ description at: 'cases' ifAbsent: [ #() ]
]

{ #category : #running }
GtsV2ReadCorpus class >> inputOf: aCase in: part [
	"The bytes that a test built for the case under input_bytes, those of its input file, or a string that says why none is available."
	| name file |
	aCase at: 'input_bytes' ifPresent: [ :bytes | ^ bytes ].
	name := aCase at: 'input_file' ifAbsent: [ ^ 'no input file' ].
	file := (self root / part) resolve: name.
	file exists ifFalse: [
		file := (self root / part) resolve: name, '.zst'.
		file exists ifFalse: [ ^ 'input absent' ].
		^ GtsZstd decompress: (file binaryReadStreamDo: [ :stream | stream upToEnd ]) ].
	^ file binaryReadStreamDo: [ :stream | stream upToEnd ]
]

{ #category : #running }
GtsV2ReadCorpus class >> decodeHeldKey: key [
	^ key isDictionary
		ifTrue: [ { GtsHex decode: (key at: 'key_id'). key at: 'algorithm'. GtsHex decode: (key at: 'public_key') } ]
		ifFalse: [ { GtsHex decode: key first. key second. GtsHex decode: key third } ]
]

{ #category : #running }
GtsV2ReadCorpus class >> run: aCase in: part [
	"One case as { status. detail }: #pass, #fail with the path of the first difference, #skipped with the reason, or #error."
	| input expected expectedBytes read capacity trusted held contentRead outcome stopped |
	(aCase includesKey: 'read_result') | (aCase includesKey: 'read_stopped')
		ifFalse: [ ^ { #skipped. 'no read result' } ].
	capacity := aCase at: 'capacity' ifAbsent: [ ^ { #skipped. 'no capacity' } ].
	(#( 'whole' 'forward' ) includes: (capacity at: 'access')) ifFalse: [ ^ { #skipped. 'access ', (capacity at: 'access') } ].
	read := aCase at: 'read' ifAbsent: [ Dictionary new ].
	(read includesKey: 'read_failure') ifTrue: [ ^ { #skipped. 'read failure' } ].
	(aCase at: 'input_file' ifAbsent: [ '' ]) ~= '' ifTrue: [
		((aCase at: 'input_file') includesSubstring: 'read-failed') | ((aCase at: 'input_file') includesSubstring: 'read_failed')
			ifTrue: [ ^ { #skipped. 'read failure: the vector carries the failed read only in its note' } ] ].
	(read at: 'marks' ifAbsent: [ nil ]) ifNotNil: [ :marks | ^ { #skipped. 'marks' } ].
	expectedBytes := GtsHex decode: (aCase at: 'read_result' ifAbsent: [ '' ]).
	expected := expectedBytes isEmpty ifFalse: [ GtsCborReader decode: expectedBytes ].
	expected ifNotNil: [
		(expected seventh first = 1) ifTrue: [ ^ { #skipped. 'first generation result' } ].
		(expected third allSatisfy: [ :claim | claim second <= (GtsV2ProfileChecks checksOf: claim first) ]) ifFalse: [ ^ { #skipped. 'holds a profile this reader does not implement' } ].
		expected fifth = #(1) ifFalse: [ ^ { #skipped. 'marks' } ] ].
	input := self inputOf: aCase in: part.
	input isString ifTrue: [ ^ { #skipped. input } ].
	trusted := (read at: 'trusted_keys' ifAbsent: [ nil ])
		ifNil: [ expected ifNil: [ #() ] ifNotNil: [ expected sixth first ] ]
		ifNotNil: [ :keys | keys collect: [ :key | GtsHex decode: key ] ].
	held := ((read at: 'held_keys' ifAbsent: [ nil ]) ifNotNil: [ :keys | (keys isEmpty or: [ keys first isString not ]) ifTrue: [ keys ] ])
		ifNil: [ expected ifNil: [ #() ] ifNotNil: [ expected sixth second ] ]
		ifNotNil: [ :keys | keys collect: [ :key | self decodeHeldKey: key ] ].
	contentRead := GtsV2ContentRead on: input.
	contentRead capacity: (GtsV2ReadCapacity fromDictionary: capacity).
	contentRead trusted: trusted held: held.
	contentRead holdsReferenceEncoder: (read at: 'holds_reference_encoder' ifAbsent: [ self recordHoldsEncoder: expected ]).
	self sealingOf: read into: contentRead.
	expected ifNotNil: [
		contentRead readers: expected first registryVersion: expected second.
		contentRead profiles: expected third marks: expected fifth ].
	expected ifNil: [
		contentRead readers: (read at: 'readers' ifAbsent: [ 1 ]) registryVersion: (read at: 'registry_version' ifAbsent: [
			(((read at: 'sealing_input' ifAbsent: [ nil ]) ifNil: [ #() ]) isEmpty) ifTrue: [ 1 ] ifFalse: [ 2 ] ]) ].
	(read includesKey: 'signal') ifTrue: [ contentRead workBudget cancelledWhen: [ true ] ].
	stopped := nil.
	outcome := [ contentRead encoding ]
		on: GtsV2BudgetExhausted, GtsV2ReadCancelled
		do: [ :stop | stopped := stop encoding. nil ].
	^ self compare: outcome stopped: stopped to: aCase expected: expected
]

{ #category : #running }
GtsV2ReadCorpus class >> recordHoldsEncoder: expected [
	"A case that does not declare holds_reference_encoder was recorded by a reader that holds it, unless its record has a claimed segment whose storage level is unchecked because no encoder was held (P7 4.4)."
	^ expected isNil or: [ (expected seventh second anySatisfy: [ :segment |
		(segment at: 15) first and: [ (segment at: 15) fourth = #(2 4) ] ]) not ]
]

{ #category : #running }
GtsV2ReadCorpus class >> sealingOf: read into: contentRead [
	| sealing |
	sealing := (read at: 'sealing_input' ifAbsent: [ nil ]).
	sealing isDictionary ifFalse: [ sealing := Dictionary new ].
	contentRead
		sealingSegmentKeys: ((sealing at: 'segment_keys' ifAbsent: [ #() ]) collect: [ :entry |
			entry isDictionary
				ifTrue: [ { GtsHex decode: (entry at: 'key_id'). GtsHex decode: (entry at: 'segment_key') } ]
				ifFalse: [ { GtsHex decode: entry first. GtsHex decode: entry second } ] ]) asArray
		recipientKeys: ((sealing at: 'recipient_keys' ifAbsent: [ #() ]) collect: [ :entry |
			entry isDictionary
				ifTrue: [ { entry at: 'suite'. GtsHex decode: (entry at: 'recipient_key_id'). GtsHex decode: (entry at: 'seed') } ]
				ifFalse: [ { entry first. GtsHex decode: entry second. GtsHex decode: entry third } ] ]) asArray
]

{ #category : #running }
GtsV2ReadCorpus class >> compare: encoding stopped: stopped to: aCase expected: expected [
	| path |
	stopped ifNotNil: [
		^ (aCase includesKey: 'read_stopped')
			ifTrue: [
				(GtsHex encode: stopped) = (aCase at: 'read_stopped')
					ifTrue: [ { #pass. 'stopped' } ]
					ifFalse: [ { #fail. 'stop ', (GtsHex encode: stopped), ' expected ', (aCase at: 'read_stopped') } ] ]
			ifFalse: [ { #fail. 'stopped ', (GtsHex encode: stopped), ' but a result is recorded' } ] ].
	(aCase includesKey: 'read_stopped') ifTrue: [ ^ { #fail. 'a result where a stop is recorded' } ].
	encoding = (GtsHex decode: (aCase at: 'read_result')) ifTrue: [ ^ { #pass. 'bytes' } ].
	path := GtsV2CborDiff firstDifferenceBetween: expected and: (GtsCborReader decode: encoding).
	^ { #fail. path ifNil: [ 'bytes differ with equal values' ] }
]

{ #category : #running }
GtsV2ReadCorpus class >> failingEntriesIn: part [
	"The entries of a part that hold a case that fails or errors, as entry file name -> description of the first such case."
	| failing |
	failing := Dictionary new.
	(self entriesIn: part) do: [ :entry |
		(self casesOf: entry second) doWithIndex: [ :aCase :index |
			| outcome |
			outcome := [ self run: aCase in: part ]
				on: Error do: [ :error | { #error. error class name, ': ', error messageText printString } ].
			(#(fail error) includes: outcome first) ifTrue: [
				failing at: entry first ifAbsentPut: [ (aCase at: 'label' ifAbsent: [ '#', index printString ]), ' ', outcome second ] ] ] ].
	^ failing
]

{ #category : #running }
GtsV2ReadCorpus class >> reportOn: part [
	"One line per entry of a part, and the first failure of each entry; as a string."
	^ self reportOn: part only: ''
]

{ #category : #running }
GtsV2ReadCorpus class >> reportOn: part only: substring [
	"The report of the entries of a part whose file name includes the substring."
	^ String streamContents: [ :out | self reportOn: part only: substring stream: out ]
]

{ #category : #running }
GtsV2ReadCorpus class >> reportOn: part only: substring stream: out [
	| totals skips |
	totals := Dictionary new.
	skips := Dictionary new.
	((self entriesIn: part) select: [ :entry | entry first includesSubstring: substring ]) do: [ :entry |
		| counts first |
		counts := Dictionary new.
		first := nil.
		(self casesOf: entry second) doWithIndex: [ :aCase :index |
			| outcome |
			outcome := [ self run: aCase in: part ]
				on: Error do: [ :error | { #error. error class name, ': ', error messageText printString } ].
			outcome first = #skipped ifTrue: [ skips at: outcome second put: (skips at: outcome second ifAbsent: [ 0 ]) + 1 ].
			counts at: outcome first put: (counts at: outcome first ifAbsent: [ 0 ]) + 1.
			totals at: outcome first put: (totals at: outcome first ifAbsent: [ 0 ]) + 1.
			(first isNil and: [ #(fail error) includes: outcome first ]) ifTrue: [
				first := (aCase at: 'label' ifAbsent: [ '#', index printString ]), ' ', outcome second ] ].
		counts isEmpty ifFalse: [
			out nextPutAll: part, '/', entry first, ' '.
			#(pass fail error skipped) do: [ :key |
				(counts at: key ifAbsent: [ 0 ]) > 0 ifTrue: [ out nextPutAll: key, '=', (counts at: key) printString, ' ' ] ].
			first ifNotNil: [ out nextPutAll: '| ', first ].
			out nextPut: Character lf ] ].
	out nextPutAll: 'TOTAL ', part, ' '.
	#(pass fail error skipped) do: [ :key | out nextPutAll: key, '=', (totals at: key ifAbsent: [ 0 ]) printString, ' ' ].
	out nextPut: Character lf.
	skips keysAndValuesDo: [ :reason :count | out nextPutAll: 'SKIP ', part, ' ', reason, ' ', count printString; nextPut: Character lf ]
]
