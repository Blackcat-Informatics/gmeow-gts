"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2FilesChecks,
	#superclass : #Object,
	#instVars : [ 'data', 'properties', 'rdfNil', 'rdfFirst', 'rdfRest', 'kinds', 'permissions', 'entries', 'entrySet', 'paths' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2FilesChecks class >> over: aProfileDataset [
	"The checks of PF-files over the default graph of the visible dataset of the fold of a file and its visible bindings."
	^ self new setData: aProfileDataset
]

{ #category : #constants }
GtsV2FilesChecks class >> namespace [
	^ 'https://w3id.org/gts/pf/files#'
]

{ #category : #constants }
GtsV2FilesChecks class >> rdf [
	^ 'http://www.w3.org/1999/02/22-rdf-syntax-ns#'
]

{ #category : #constants }
GtsV2FilesChecks class >> kindNames [
	^ #('RegularFile' 'Directory' 'SymbolicLink' 'HardLink' 'Fifo' 'CharacterDevice' 'BlockDevice' 'Socket')
]

{ #category : #constants }
GtsV2FilesChecks class >> permissionNames [
	^ #('OwnerRead' 'OwnerWrite' 'OwnerExecute' 'GroupRead' 'GroupWrite' 'GroupExecute' 'OtherRead' 'OtherWrite' 'OtherExecute' 'SetUserId' 'SetGroupId' 'Sticky')
]

{ #category : #constants }
GtsV2FilesChecks class >> ranges [
	"Each property of PF-files section 2.4 with the range it allows, as { name. range }."
	^ #( #('path' #list) #('kind' #kind) #('permission' #permission) #('modified' #time) #('ownerId' #count) #('groupId' #count)
		#('ownerName' #name) #('groupName' #name) #('deviceMajor' #count) #('deviceMinor' #count) #('linkTarget' #name)
		#('hardLinkOf' #node) #('extendedAttribute' #node) #('attributeName' #name) #('attributeValue' #octets)
		#('archiveRecord' #node) #('recordKey' #key) #('recordValue' #octets) )
]

{ #category : #constants }
GtsV2FilesChecks class >> entryProperties [
	^ #('path' 'kind' 'permission' 'modified' 'ownerId' 'groupId' 'ownerName' 'groupName' 'extendedAttribute' 'archiveRecord')
]

{ #category : #constants }
GtsV2FilesChecks class >> functionalProperties [
	"The functional properties and those of which exactly one statement is allowed, other than path and kind."
	^ #('modified' 'ownerId' 'groupId' 'ownerName' 'groupName' 'deviceMajor' 'deviceMinor' 'linkTarget' 'hardLinkOf' 'attributeName' 'attributeValue' 'recordKey' 'recordValue')
]

{ #category : #constants }
GtsV2FilesChecks class >> requiredOf: kind [
	"The properties that an entry of a kind must state."
	(#('CharacterDevice' 'BlockDevice') includes: kind) ifTrue: [ ^ #('deviceMajor' 'deviceMinor') ].
	kind = 'SymbolicLink' ifTrue: [ ^ #('linkTarget') ].
	kind = 'HardLink' ifTrue: [ ^ #('hardLinkOf') ].
	^ #()
]

{ #category : #constants }
GtsV2FilesChecks class >> kindsOfProperty: name [
	"The kinds of entry that may state a property of a kind, or nil for a property of no kind."
	(#('deviceMajor' 'deviceMinor') includes: name) ifTrue: [ ^ #('CharacterDevice' 'BlockDevice') ].
	name = 'linkTarget' ifTrue: [ ^ #('SymbolicLink') ].
	name = 'hardLinkOf' ifTrue: [ ^ #('HardLink') ].
	^ nil
]

{ #category : #constants }
GtsV2FilesChecks class >> judges [
	"The selectors of checks 1 to 11."
	^ #(#judgeEntryPath #judgeComponent #judgeDuplicatePath #judgeMissingParent #judgeKind #judgeContentBinding #judgeCardinality #judgeDomain #judgeValue #judgeHardLink #judgeRecord)
]

{ #category : #initialization }
GtsV2FilesChecks >> setData: aProfileDataset [
	| type entry |
	data := aProfileDataset.
	properties := Dictionary new.
	self class ranges do: [ :range | properties at: range first put: (data iri: self class namespace , range first) ].
	rdfNil := data iri: self class rdf , 'nil'.
	rdfFirst := data iri: self class rdf , 'first'.
	rdfRest := data iri: self class rdf , 'rest'.
	kinds := Dictionary new.
	self class kindNames do: [ :name | kinds at: name put: (data iri: self class namespace , name) ].
	permissions := (self class permissionNames collect: [ :name | data iri: self class namespace , name ]) select: [ :id | id notNil ].
	type := data iri: self class rdf , 'type'.
	entry := data iri: self class namespace , 'Entry'.
	entries := (entry isNil or: [ type isNil ])
		ifTrue: [ #() ]
		ifFalse: [
			(data subjects select: [ :node |
				((data objectsOf: node predicate: type) includes: entry) and: [ data isNode: node ] ]) asSortedCollection asArray ].
	entrySet := entries asSet
]

{ #category : #checking }
GtsV2FilesChecks >> violationsChecks: checks [
	"PF-files section 5, checks 1 to 11, as { check. count of subjects } for each failing check up to the number of checks that the reader states."
	| found |
	found := OrderedCollection new.
	(self class judges first: checks) doWithIndex: [ :selector :number |
		| count |
		count := self perform: selector.
		count > 0 ifTrue: [ found add: { number. count } ] ].
	^ found
]

{ #category : #private }
GtsV2FilesChecks >> objects: node named: name [
	^ data objectsOf: node predicate: (properties at: name)
]

{ #category : #private }
GtsV2FilesChecks >> valueOf: term kind: kind [
	^ data valueOf: term kind: kind
]

{ #category : #private }
GtsV2FilesChecks >> kindNameOf: node [
	"The kind of an entry that has exactly one f:kind of the eight, and for a root entry only Directory; else nil."
	| found path |
	found := self objects: node named: 'kind'.
	found size = 1 ifFalse: [ ^ nil ].
	path := self objects: node named: 'path'.
	(path size = 1 and: [ path first = rdfNil and: [ found first ~= (kinds at: 'Directory') ] ]) ifTrue: [ ^ nil ].
	^ self class kindNames detect: [ :name | (kinds at: name) notNil and: [ (kinds at: name) = found first ] ] ifNone: [ nil ]
]

{ #category : #private }
GtsV2FilesChecks >> pathOf: node [
	"The member terms of the well-formed path of an entry, or nil."
	| found |
	found := self objects: node named: 'path'.
	^ found size = 1 ifTrue: [ self membersOf: found first ]
]

{ #category : #private }
GtsV2FilesChecks >> membersOf: head [
	"PF-files section 2.3: the members of the list at the head, an empty array for rdf:nil, or nil when the list is not well formed."
	| members seen node firstOf restOf |
	head = rdfNil ifTrue: [ ^ #() ].
	members := OrderedCollection new.
	seen := Set new.
	node := head.
	[ node = rdfNil ] whileFalse: [
		(seen includes: node) ifTrue: [ ^ nil ].
		(data isBlank: node) ifFalse: [ ^ nil ].
		(data statementsInto: node) = 1 ifFalse: [ ^ nil ].
		(rdfFirst isNil or: [ rdfRest isNil ]) ifTrue: [ ^ nil ].
		seen add: node.
		firstOf := data objectsOf: node predicate: rdfFirst.
		restOf := data objectsOf: node predicate: rdfRest.
		(firstOf size = 1 and: [ restOf size = 1 ]) ifFalse: [ ^ nil ].
		members add: firstOf first.
		node := restOf first ].
	^ members asArray
]

{ #category : #private }
GtsV2FilesChecks >> isValidComponent: term [
	| octets |
	octets := self valueOf: term kind: 5.
	^ octets notNil and: [ octets ~= #[] and: [ octets ~= #[46] and: [ octets ~= #[46 46] ] ] ]
]

{ #category : #private }
GtsV2FilesChecks >> validPathOf: node [
	| path |
	path := self pathOf: node.
	^ (path notNil and: [ path allSatisfy: [ :member | self isValidComponent: member ] ]) ifTrue: [ path ]
]

{ #category : #private }
GtsV2FilesChecks >> validPaths [
	"The octet strings of the valid path of each entry that has one, by entry."
	^ paths ifNil: [
		paths := Dictionary new.
		entries do: [ :node |
			(self validPathOf: node) ifNotNil: [ :path |
				paths at: node put: (path collect: [ :member | self valueOf: member kind: 5 ]) ] ].
		paths ]
]

{ #category : #private }
GtsV2FilesChecks >> recordsNamed: name [
	"The terms that are the object of a statement of a property."
	| found |
	found := Set new.
	data subjects do: [ :node | found addAll: (self objects: node named: name) ].
	^ found
]

{ #category : #judging }
GtsV2FilesChecks >> judgeEntryPath [
	"Check 1: an entry that has not exactly one path statement, or a path that is not well formed."
	^ entries count: [ :node | (self pathOf: node) isNil ]
]

{ #category : #judging }
GtsV2FilesChecks >> judgeComponent [
	"Check 2: an entry with a well-formed path one of whose members is not a valid component."
	^ entries count: [ :node |
		(self pathOf: node) ifNil: [ false ] ifNotNil: [ :path | (path allSatisfy: [ :member | self isValidComponent: member ]) not ] ]
]

{ #category : #judging }
GtsV2FilesChecks >> judgeDuplicatePath [
	"Check 3: an entry with a valid path that equals the path of another entry."
	| seen |
	seen := Dictionary new.
	self validPaths do: [ :path | seen at: path put: (seen at: path ifAbsent: [ 0 ]) + 1 ].
	^ self validPaths count: [ :path | (seen at: path) > 1 ]
]

{ #category : #judging }
GtsV2FilesChecks >> judgeMissingParent [
	"Check 4: an entry with a valid path some proper prefix of which, other than the empty path, is the path of no directory entry."
	| trie directories missing |
	trie := Dictionary new.
	directories := Set new.
	self validPaths keysAndValuesDo: [ :node :path |
		(self kindNameOf: node) = 'Directory' ifTrue: [
			| prefix |
			prefix := 0.
			path do: [ :component |
				prefix := trie at: { prefix. component } ifAbsentPut: [ trie size + 1 ] ].
			directories add: prefix ] ].
	missing := 0.
	self validPaths do: [ :path |
		| prefix lacking |
		prefix := 0.
		lacking := false.
		(path isEmpty ifTrue: [ path ] ifFalse: [ path allButLast ]) do: [ :component |
			lacking ifFalse: [
				| found |
				found := trie at: { prefix. component } ifAbsent: [ nil ].
				(found isNil or: [ (directories includes: found) not ])
					ifTrue: [ lacking := true ]
					ifFalse: [ prefix := found ] ] ].
		lacking ifTrue: [ missing := missing + 1 ] ].
	^ missing
]

{ #category : #judging }
GtsV2FilesChecks >> judgeKind [
	"Check 5: an entry that has not exactly one of the eight kinds, or a root entry that is no directory."
	^ entries count: [ :node |
		| path root |
		path := self objects: node named: 'path'.
		root := path size = 1 and: [ path first = rdfNil ].
		(self kindNameOf: node) isNil or: [ root and: [ (self kindNameOf: node) ~= 'Directory' ] ] ]
]

{ #category : #judging }
GtsV2FilesChecks >> judgeContentBinding [
	"Check 6: a regular file that has not exactly one visible blob binding, or an entry of another kind that has a visible binding."
	^ entries count: [ :node |
		| kind |
		kind := self kindNameOf: node.
		kind = 'RegularFile'
			ifTrue: [ (data bindingsOf: node) ~= 1 or: [ (data blobBindingsOf: node) ~= 1 ] ]
			ifFalse: [ kind notNil and: [ (data bindingsOf: node) > 0 ] ] ]
]

{ #category : #judging }
GtsV2FilesChecks >> judgeCardinality [
	"Check 7: a repeated functional or exactly-one property, a missing property that the kind requires, or a record that lacks its name, key or value."
	| failing |
	failing := Set new.
	data subjects do: [ :node |
		(self class functionalProperties anySatisfy: [ :name | (self objects: node named: name) size > 1 ]) ifTrue: [ failing add: node ] ].
	entries do: [ :node |
		(self kindNameOf: node) ifNotNil: [ :kind |
			((self class requiredOf: kind) anySatisfy: [ :name | (self objects: node named: name) isEmpty ]) ifTrue: [ failing add: node ] ] ].
	{ { 'extendedAttribute'. #('attributeName' 'attributeValue') }. { 'archiveRecord'. #('recordKey' 'recordValue') } } do: [ :pair |
		(self recordsNamed: pair first) do: [ :record |
			(pair second anySatisfy: [ :name | (self objects: record named: name) isEmpty ]) ifTrue: [ failing add: record ] ] ].
	^ failing size
]

{ #category : #judging }
GtsV2FilesChecks >> judgeDomain [
	"Check 8: a statement of a property of 2.4 on a subject outside its domain, or a record that is the object of several statements of its link."
	| attributes archives failing |
	attributes := self recordsNamed: 'extendedAttribute'.
	archives := self recordsNamed: 'archiveRecord'.
	failing := Set new.
	data subjects do: [ :node |
		self class ranges do: [ :range |
			| name ok |
			name := range first.
			(self objects: node named: name) isEmpty ifFalse: [
				ok := (self class entryProperties includes: name)
					ifTrue: [ entrySet includes: node ]
					ifFalse: [
						(self class kindsOfProperty: name)
							ifNotNil: [ :allowed | (entrySet includes: node) and: [ allowed includes: (self kindNameOf: node) ] ]
							ifNil: [
								(#('attributeName' 'attributeValue') includes: name)
									ifTrue: [ attributes includes: node ]
									ifFalse: [ archives includes: node ] ] ].
				ok ifFalse: [ failing add: node ] ] ] ].
	#('extendedAttribute' 'archiveRecord') do: [ :name |
		| counted |
		counted := Dictionary new.
		data subjects do: [ :node |
			(self objects: node named: name) do: [ :record | counted at: record put: (counted at: record ifAbsent: [ 0 ]) + 1 ] ].
		counted keysAndValuesDo: [ :record :number | number > 1 ifTrue: [ failing add: record ] ] ].
	^ failing size
]

{ #category : #private }
GtsV2FilesChecks >> isTerm: term inRange: range [
	| lexical |
	range = #list ifTrue: [ ^ (data isBlank: term) or: [ term = rdfNil ] ].
	range = #kind ifTrue: [ ^ (kinds anySatisfy: [ :id | id notNil and: [ id = term ] ]) ].
	range = #permission ifTrue: [ ^ permissions includes: term ].
	range = #time ifTrue: [ ^ data hasValueOf: term kind: 4 ].
	range = #count ifTrue: [ ^ (self valueOf: term kind: 2) notNil ].
	range = #name ifTrue: [ ^ (self valueOf: term kind: 5) ifNil: [ false ] ifNotNil: [ :octets | octets notEmpty ] ].
	range = #octets ifTrue: [ ^ (self valueOf: term kind: 5) notNil ].
	range = #key ifTrue: [
		lexical := data lexicalOfTyped: term.
		^ lexical notNil and: [ (data datatypeOf: term) = 'http://www.w3.org/2001/XMLSchema#string' and: [ lexical notEmpty ] ] ].
	^ data isNode: term
]

{ #category : #judging }
GtsV2FilesChecks >> judgeValue [
	"Check 9: a statement of a property of 2.4 whose object is not of its range."
	| failing |
	failing := Set new.
	data subjects do: [ :node |
		self class ranges do: [ :range |
			((self objects: node named: range first) anySatisfy: [ :term | (self isTerm: term inRange: range second) not ])
				ifTrue: [ failing add: node ] ] ].
	^ failing size
]

{ #category : #judging }
GtsV2FilesChecks >> judgeHardLink [
	"Check 10: an entry of kind HardLink whose hardLinkOf object is not an entry of kind RegularFile."
	^ entries count: [ :node |
		(self kindNameOf: node) = 'HardLink' and: [
			(self objects: node named: 'hardLinkOf') anySatisfy: [ :target |
				(entrySet includes: target) not or: [ (self kindNameOf: target) ~= 'RegularFile' ] ] ] ]
]

{ #category : #judging }
GtsV2FilesChecks >> judgeRecord [
	"Check 11: an entry two of whose attribute records have equal names, or two of whose archive records have equal keys."
	^ entries count: [ :node |
		{ { 'extendedAttribute'. 'attributeName' }. { 'archiveRecord'. 'recordKey' } } anySatisfy: [ :pair |
			| seen |
			seen := Dictionary new.
			(self objects: node named: pair first) do: [ :record |
				(self objects: record named: pair second) asSet do: [ :term | seen at: term put: (seen at: term ifAbsent: [ 0 ]) + 1 ] ].
			seen anySatisfy: [ :number | number > 1 ] ] ]
]
