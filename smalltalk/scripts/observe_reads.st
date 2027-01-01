"SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>"
"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

"Runs the shared v2 read vectors of a work list through the Smalltalk engine.

The work list is the one scripts/v2_read_work.py writes. Each line is read as a whole read under its
declaration. A row whose sixth field is profile also carries result: each failed profile check of the
read, with the sum of the counts of its profile_violation findings, in ascending check order. The
observations are JSON lines in the format scripts/count_ts_reads.py compares.

Run it in the Smalltalk container from /opt/pharo after the Gts baseline is loaded and saved, with
GTS_WORK_TSV and GTS_OBSERVATIONS_JSONL in the environment:

  pharo st --quit observe_reads.st

The --quit option is required: without it the image stays running after the script finishes."

| tab present violation collect profileReport firstGeneration sealing read splitTabs observe workPath outPath lines observations |

tab := Character tab.

"The value of a present option [2, value], or nil for an absent option [1] or a malformed one."
present := [ :option |
	(option isArray and: [ option size = 2 and: [ option first = 2 ] ])
		ifTrue: [ option second ]
		ifFalse: [ nil ] ].

"The check and count of a profile_violation finding, or nil for any other array. A finding is
[46, option, option, subject, option, option, option(count)], and a profile subject is [4, profile,
option(check)] (P2 section 6.1)."
violation := [ :node |
	| subject check count |
	(node isArray and: [ node size = 7 and: [ node first = 46 ] ])
		ifFalse: [ nil ]
		ifTrue: [
			subject := present value: (node at: 3).
			(subject isArray and: [ subject size = 3 and: [ subject first = 4 ] ])
				ifFalse: [ nil ]
				ifTrue: [
					check := present value: (subject at: 3).
					check isInteger ifFalse: [ Error signal: 'profile_violation without a check' ].
					count := present value: (node at: 7).
					count isInteger ifFalse: [ count := 0 ].
					(check < 0 or: [ count < 0 ])
						ifTrue: [ Error signal: 'profile_violation with a negative check or count' ].
					{ check. count } ] ] ].

"Adds the count of every profile_violation finding under node to its check."
collect := [ :node :failed |
	| found |
	node isArray ifTrue: [
		found := violation value: node.
		found ifNotNil: [
			failed at: found first put: (failed at: found first ifAbsent: [ 0 ]) + found second ].
		node do: [ :item | collect value: item value: failed ] ].
	node isDictionary ifTrue: [
		node keysAndValuesDo: [ :key :item |
			collect value: key value: failed.
			collect value: item value: failed ] ].
	(node isKindOf: GtsCborTag) ifTrue: [ collect value: node value value: failed ] ].

"The first-generation result of a read whose file_result is the first-generation variant (item 6 is [1, bstr]), as a JSON member; empty otherwise."
firstGeneration := [ :readResult |
	| file |
	file := (GtsCborReader itemsFrom: readResult) first at: 7.
	file first = 1
		ifTrue: [ ',"first_generation_result":', (STONJSON toString: (GtsHex encode: file second)) ]
		ifFalse: [ '' ] ].

"The profile report of a read result, encoded as a JSON object."
profileReport := [ :readResult |
	| items failed checks |
	items := GtsCborReader itemsFrom: readResult.
	items size = 1 ifFalse: [ Error signal: 'CBOR: the read result is not one item' ].
	failed := Dictionary new.
	collect value: items first value: failed.
	checks := failed keys asSortedCollection asArray.
	'{"profile":', (STONJSON toString: (checks collect: [ :check | { check. failed at: check } ])),
		',"core":[]}' ].

"Gives a read the sealing input of its declaration, in the form of the read vectors: segment_keys of key_id and
segment_key, and recipient_keys of suite, recipient_key_id and seed. A read without one has no key."
sealing := [ :keys :contentRead |
	contentRead
		sealingSegmentKeys: (keys ifNil: [ #() ] ifNotNil: [
			((keys at: 'segment_keys' ifAbsent: [ #() ]) collect: [ :entry |
				{ GtsHex decode: (entry at: 'key_id'). GtsHex decode: (entry at: 'segment_key') } ]) asArray ])
		recipientKeys: (keys ifNil: [ #() ] ifNotNil: [
			((keys at: 'recipient_keys' ifAbsent: [ #() ]) collect: [ :entry |
				{ entry at: 'suite'. GtsHex decode: (entry at: 'recipient_key_id'). GtsHex decode: (entry at: 'seed') } ]) asArray ]) ].

"The bytes of one read of the input under its declaration."
read := [ :data :declaration |
	| contentRead capacity |
	contentRead := GtsV2ContentRead on: data.
	capacity := Dictionary new.
	(declaration at: 'capacity') keysAndValuesDo: [ :name :count | capacity at: name put: count ].
	#('cryptographic_units' 'rebuilt_bytes_per_read' 'formed_bytes_per_read') do: [ :name |
		capacity at: name put: (declaration at: name) ].
	contentRead capacity: (GtsV2ReadCapacity fromDictionary: capacity).
	contentRead holdsReferenceEncoder: (declaration at: 'holds_reference_encoder').
	contentRead trusted: #() held: #().
	sealing value: (declaration at: 'sealing_input' ifAbsent: [ nil ]) value: contentRead.
	contentRead readers: (declaration at: 'readers') registryVersion: (declaration at: 'registry_version').
	contentRead profiles: (declaration at: 'profiles') marks: #(1).
	contentRead encoding ].

"Splits a line on tabs, keeping empty fields."
splitTabs := [ :line |
	| stream fields |
	stream := ReadStream on: line, (String with: tab).
	fields := OrderedCollection new.
	[ stream atEnd ] whileFalse: [ fields add: (stream upTo: tab) ].
	fields asArray ].

"Reads one work-list row and answers its observation as a JSON object. A read that raises an
error is an observation with its exception class as the error; the message goes to standard error."
observe := [ :fields |
	| head file data encoded failure |
	head := '{"id":', (STONJSON toString: (fields at: 1)),
		',"suite_sha256":', (STONJSON toString: (fields at: 2)),
		',"input_sha256":', (STONJSON toString: (fields at: 3)).
	file := (fields at: 4) asFileReference.
	file exists
		ifFalse: [ head, ',"error":', (STONJSON toString: 'io: input absent'), '}' ]
		ifTrue: [
			data := file binaryReadStreamDo: [ :stream | stream upToEnd ].
			failure := nil.
			[ encoded := read value: data value: (STONJSON fromString: (fields at: 5)) ]
				on: Error do: [ :error | failure := error ].
			failure isNil
				ifTrue: [
					head,
						(((fields at: 6) = 'profile')
							ifTrue: [ ',"result":', (profileReport value: encoded) ]
							ifFalse: [ '' ]),
						',"read_result":', (STONJSON toString: (GtsHex encode: encoded)),
						(firstGeneration value: encoded), '}' ]
				ifFalse: [
					Stdio stderr
						nextPutAll: (fields at: 1); nextPutAll: ': ';
						nextPutAll: failure class name; nextPutAll: ': ';
						nextPutAll: failure messageText asString; lf; flush.
					head, ',"error":', (STONJSON toString: failure class name), '}' ] ] ].

workPath := OSEnvironment current at: 'GTS_WORK_TSV' ifAbsent: [ Error signal: 'GTS_WORK_TSV is not set' ].
outPath := OSEnvironment current at: 'GTS_OBSERVATIONS_JSONL' ifAbsent: [ Error signal: 'GTS_OBSERVATIONS_JSONL is not set' ].

observations := OrderedCollection new.
lines := workPath asFileReference contents lines.
lines doWithIndex: [ :line :number |
	line isEmpty ifFalse: [
		| fields |
		fields := splitTabs value: line.
		fields size = 6 ifFalse: [ Error signal: 'work line ', number printString, ': bad field count' ].
		observations add: (observe value: fields) ] ].

outPath asFileReference ensureCreateFile writeStreamDo: [ :stream |
	observations do: [ :each | stream nextPutAll: each; lf ] ].
