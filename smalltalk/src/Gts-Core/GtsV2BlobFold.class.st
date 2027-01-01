"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2BlobFold,
	#superclass : #Object,
	#instVars : [ 'limit', 'total', 'refusing', 'forward' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2BlobFold class >> limit: rebuiltBytesPerRead [
	^ self new setLimit: rebuiltBytesPerRead
]

{ #category : #decoding }
GtsV2BlobFold class >> membersOfFrameType: type content: content bytes: bytes [
	"As membersOfFrameType:content:bytes:newer: for a segment whose registry version the reader implements."
	^ self membersOfFrameType: type content: content bytes: bytes newer: false
]

{ #category : #decoding }
GtsV2BlobFold class >> membersOfFrameType: type content: content bytes: bytes newer: newer [
	"The members of the content of a blob frame (P4, frames 8 to 13) as { kind. digest. total length. body. entries }, kind 1 chunk, 2 blob, 3 recipe, 4 value, in directory order; or the one member of kind 0 for an external blob. Signals GtsV2EnvelopeError with the P2 reason of the first violation, and GtsV2UnknownContentCode for the name algorithm of an external blob that only a later registry version can hold, when the segment is newer than the reader (P2-62)."
	| pack members |
	type = 12 ifTrue: [ ^ { self externalMember: content newer: newer } ].
	type = 13 ifFalse: [ ^ { self memberOfType: type content: content bytes: bytes } ].
	pack := GtsV2Pack read: content bytes: bytes.
	members := OrderedCollection new.
	pack membersDo: [ :memberType :fields :start :size :index |
		members add: (self memberOfType: memberType content: fields bytes: (bytes copyFrom: start to: start + size - 1)) ].
	^ members asArray
]

{ #category : #decoding }
GtsV2BlobFold class >> externalMember: content newer: newer [
	"The declaration of a blob stored elsewhere (frame 12), as the member { 0. digest. length. nil. entries }."
	| fields name algorithm digest length |
	fields := content fields: 3.
	name := fields next fields: 2.
	algorithm := name next uint.
	(newer and: [ algorithm > 1 ]) ifTrue: [ GtsV2UnknownContentCode signal ].
	algorithm = 1 ifFalse: [ GtsV2EnvelopeError signal: 'unregistered_value' ].
	digest := GtsV2RdfColumns body: name next size: 32.
	length := fields next uint.
	^ { 0. digest. length. nil. #(). (self checkMedia: fields next) }
]

{ #category : #decoding }
GtsV2BlobFold class >> checkMedia: field [
	"The media type of a declaration, or nil when it names none."
	| text |
	field optionUpTo: field end do: [ :media | text := GtsV2RdfColumns text: media ].
	^ text
]

{ #category : #decoding }
GtsV2BlobFold class >> memberOfType: type content: content bytes: bytes [
	| fields digest length count entries media |
	fields := content fields: (#(1 2 4 3) at: type - 7).
	digest := GtsV2RdfColumns body: fields next size: 32.
	type = 8 ifTrue: [ ^ { 1. digest. bytes size. bytes. #() } ].
	type = 9 ifTrue: [
		media := self checkMedia: fields next.
		^ { 2. digest. bytes size. bytes. #(). media } ].
	length := fields next uint.
	type = 10 ifTrue: [ media := self checkMedia: fields next ].
	count := fields next uint.
	entries := self entriesOf: bytes count: count total: length minimum: (type = 10 ifTrue: [ 2 ] ifFalse: [ 1 ]).
	^ { type - 7. digest. length. bytes. entries. media }
]

{ #category : #decoding }
GtsV2BlobFold class >> entriesOf: bytes count: count total: length minimum: minimum [
	| entries sum |
	count < minimum ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ].
	"The grammar of the list in the order of its bytes comes before the counts (P1 3.1)."
	[ (GtsV2PayloadGrammar new cursor: (GtsV2PayloadCursor on: bytes)) entries ]
		on: GtsV2FramingError do: [ :error | GtsV2EnvelopeError signal: 'wrong_length' ].
	entries := GtsV2RdfColumns readItem: bytes with: [ :entry |
		| pair |
		pair := entry fields: 2.
		{ (GtsV2RdfColumns body: pair next size: 32). pair next uint } ].
	GtsV2RdfColumns requireCount: count in: entries.
	sum := 0.
	entries do: [ :entry |
		entry second = 0 ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ].
		sum := sum + entry second ].
	sum > 18446744073709551615 ifTrue: [ GtsV2EnvelopeError signal: 'out_of_range' ].
	sum = length ifFalse: [ GtsV2EnvelopeError signal: 'inconsistent_counts' ].
	^ entries
]

{ #category : #initialization }
GtsV2BlobFold >> setLimit: rebuiltBytesPerRead [
	limit := rebuiltBytesPerRead.
	total := 0.
	refusing := false.
	forward := false.
	^ self
]

{ #category : #accessing }
GtsV2BlobFold >> rebuiltTotal [
	"The bytes the read rebuilt and counted against rebuilt_bytes_per_read."
	^ total
]

{ #category : #configuring }
GtsV2BlobFold >> forward: aBoolean [
	"A fold of the access forward checks the units and runs no rebuild (P7 3.7, R14): every declaration has the rebuild state not_run, and no unit is reported as unreferenced."
	forward := aBoolean
]

{ #category : #folding }
GtsV2BlobFold >> foldSegment: frames [
	"The rebuilds and findings of the blob frames of one segment, in file order. Each frame is { position. members. whether it is a pack. whether a sealed frame opened to it }. The answer maps a frame position to { rebuild records. findings }, a rebuild record being { member index or nil. state code. reason code or nil. the verified unit bodies or nil. the position of the last unit of a refused rebuild or nil } and a finding { code. reason code or nil. count or nil } in the P2 numbering; and an entry under #unreferenced lists the positions of the chunks no declaration names, and #values lists { digest. length. position. rebuild } for each value declaration, a verified rebuild carrying its unit bodies as a fourth element."
	| units records result chunks referenced values sealedOnly |
	values := OrderedCollection new.
	units := Dictionary new.
	result := Dictionary new.
	chunks := OrderedCollection new.
	referenced := Set new.
	records := OrderedCollection new.
	frames do: [ :frame |
		frame second doWithIndex: [ :member :index |
			records add: { frame first. (frame third ifTrue: [ index - 1 ] ifFalse: [ nil ]). member } ] ].
	sealedOnly := self sealedOnlyUnitsOf: frames.
	records do: [ :record |
		| member verified |
		member := record third.
		(member first between: 1 and: 2) ifTrue: [
			verified := (GtsBlake3 deriveWith: 'gts2 unit' bytes: member fourth) = member second.
			verified
				ifTrue: [ units at: member second ifAbsentPut: [ { record first. member fourth } ] ]
				ifFalse: [ (self entryAt: record first in: result) second add: { 13. 12. nil } ].
			member first = 1
				ifTrue: [ chunks add: { member second. record first } ]
				ifFalse: [ referenced add: member second ] ] ].
	records do: [ :record |
		| member outcome |
		member := record third.
		member first >= 3 ifTrue: [
			member fifth do: [ :entry | referenced add: entry first ].
			outcome := forward
				ifTrue: [ { 4. nil. nil } ]
				ifFalse: [ self rebuild: member units: units position: record first ].
			(self entryAt: record first in: result) first add: { record second. outcome first. outcome second. (outcome size > 3 ifTrue: [ outcome fourth ]).
				(outcome first = 3 ifTrue: [ self lastUnitOf: member in: units ]) }.
			member first = 4 ifTrue: [ values add: { member second. member third. record first. outcome } ].
			self findingsOf: outcome into: (self entryAt: record first in: result) second ] ].
	sealedOnly ifNotEmpty: [
		frames do: [ :frame |
			(frame fourth not and: [ frame second anySatisfy: [ :member |
				member first >= 3 and: [ member fifth anySatisfy: [ :entry | sealedOnly includes: entry first ] ] ] ])
				ifTrue: [ (self entryAt: frame first in: result) second add: { 53. nil. nil } ] ] ].
	result at: #values put: values.
	result at: #unreferenced put: (forward
		ifTrue: [ #() ]
		ifFalse: [ (chunks reject: [ :chunk | referenced includes: chunk first ]) collect: [ :chunk | chunk second ] ]).
	^ result
]

{ #category : #private }
GtsV2BlobFold >> sealedOnlyUnitsOf: frames [
	"The digests of the units of a segment that only its opened sealed packs hold (P8-42). A read with the access forward judges the units alone (P7 3.7, R14)."
	| clear sealed |
	clear := Set new.
	sealed := Set new.
	(forward or: [ frames noneSatisfy: [ :frame | frame fourth ] ]) ifTrue: [ ^ sealed ].
	frames do: [ :frame |
		frame second do: [ :member |
			(member first between: 1 and: 2) ifTrue: [
				(frame fourth ifTrue: [ sealed ] ifFalse: [ clear ]) add: member second ] ] ].
	^ sealed reject: [ :digest | clear includes: digest ]
]

{ #category : #private }
GtsV2BlobFold >> lastUnitOf: member in: units [
	"The position of the last of the verified units a recipe names, each at its first position, or nil when a unit is missing: a refused recipe stands as unchecked in a graph state only when every unit lies before the commit."
	| end |
	end := 0.
	member fifth do: [ :entry |
		| unit |
		unit := units at: entry first ifAbsent: [ ^ nil ].
		end := end max: unit first ].
	^ end
]

{ #category : #private }
GtsV2BlobFold >> entryAt: position in: result [
	^ result at: position ifAbsentPut: [ { OrderedCollection new. OrderedCollection new } ]
]

{ #category : #private }
GtsV2BlobFold >> findingsOf: outcome into: findings [
	"The findings of a rebuild: state 1 verified, 2 incomplete, 3 refused, 4 not run."
	outcome first = 3 ifTrue: [ ^ findings add: { 20. 89. outcome third } ].
	outcome first = 2 ifFalse: [ ^ self ].
	outcome second = 24
		ifTrue: [ findings add: { 19. 24. nil } ]
		ifFalse: [ findings add: { 13. outcome second. nil } ]
]

{ #category : #private }
GtsV2BlobFold >> rebuild: member units: units position: position [
	"{ state. reason code or nil. count or nil }: 1 verified, 2 incomplete with reason 24 chunk, 14 blob_length or 15 blob_digest, 3 refused with the charge."
	| charge hasher parts |
	charge := total + member third.
	(refusing or: [ charge > limit ]) ifTrue: [
		refusing := true.
		^ { 3. nil. charge min: 18446744073709551615 } ].
	total := charge.
	parts := OrderedCollection new.
	member fifth do: [ :entry |
		| unit |
		unit := units at: entry first ifAbsent: [ nil ].
		(unit isNil or: [ unit first > position ]) ifTrue: [ ^ { 2. 24. nil } ].
		unit second size = entry second ifFalse: [ ^ { 2. 14. nil } ].
		parts add: unit second ].
	hasher := GtsBlake3 deriveWith: 'gts2 unit' updatingWith: [ :update |
		parts do: [ :part | update value: part value: 1 value: part size + 1 ] ].
	^ hasher = member second ifTrue: [ { 1. nil. nil. parts } ] ifFalse: [ { 2. 15. nil } ]
]
