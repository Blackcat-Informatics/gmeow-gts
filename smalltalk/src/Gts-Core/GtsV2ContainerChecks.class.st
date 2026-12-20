"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2ContainerChecks,
	#superclass : #Object,
	#instVars : [ 'data', 'folded', 'content', 'suppressFrames', 'vocabulary', 'exports', 'observations', 'kinds', 'owners', 'states' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2ContainerChecks class >> over: aProfileDataset folded: aLabellingFolded content: aLabellingContent suppressFrames: count [
	"The checks of PF-container (profile 6) over the visible dataset of the fold of a file and the graph states that its exports name. The count of check 1 reads the items of the file and not its fold."
	^ self new setData: aProfileDataset folded: aLabellingFolded content: aLabellingContent suppressFrames: count
]

{ #category : #constants }
GtsV2ContainerChecks class >> namespace [
	^ 'https://w3id.org/gts/pf/container#'
]

{ #category : #constants }
GtsV2ContainerChecks class >> rdfType [
	^ 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type'
]

{ #category : #constants }
GtsV2ContainerChecks class >> kindNames [
	^ #('RdfResource' 'NonRdfResource' 'ContainerResource' 'Unreadable' 'Absent')
]

{ #category : #constants }
GtsV2ContainerChecks class >> exportProperties [
	"Name, least and greatest number of statements (nil for no greatest number) and the range of the objects (PF-container 3.3)."
	^ #( #('previousExport' 0 1 #export) #('root' 1 1 #iri) #('retrievedBy' 1 1 #iri) #('exportedAt' 1 1 #time) #('complete' 1 1 #truth) )
]

{ #category : #constants }
GtsV2ContainerChecks class >> observationProperties [
	"PF-container 3.4; relationType is judged beside auxiliaryFor, its number is not fixed alone."
	^ #( #('export' 1 1 #export) #('resource' 1 1 #iri) #('retrievedIri' 0 1 #iri) #('kind' 1 1 #kind) #('retrievedAt' 1 1 #time)
		#('lastModified' 0 1 #time) #('mediaType' 0 1 #octets) #('entityTag' 0 1 #octets) #('graph' 0 1 #node) #('status' 0 1 #count)
		#('auxiliaryFor' 0 1 #iri) #('contains' 0 nil #iri) #('parent' 0 1 #iri) #('managedPredicate' 0 nil #iri) )
]

{ #category : #initialization }
GtsV2ContainerChecks >> setData: aProfileDataset folded: aLabellingFolded content: aLabellingContent suppressFrames: count [
	| type |
	data := aProfileDataset.
	folded := aLabellingFolded.
	content := aLabellingContent.
	suppressFrames := count.
	states := Dictionary new.
	vocabulary := Dictionary new.
	#('Export' 'Observation' 'relationType'), self class kindNames,
		(self class exportProperties collect: [ :each | each first ]),
		(self class observationProperties collect: [ :each | each first ]) do: [ :name |
			vocabulary at: name put: (data iri: self class namespace , name) ].
	type := data iri: self class rdfType.
	exports := self subjectsOfClass: 'Export' type: type.
	observations := self subjectsOfClass: 'Observation' type: type.
	kinds := (self class kindNames collect: [ :name | vocabulary at: name ]) reject: [ :term | term isNil ].
	owners := Dictionary new.
	observations do: [ :observation |
		(self objects: observation name: 'graph') do: [ :name |
			(owners at: name ifAbsentPut: [ Set new ]) add: observation ] ]
]

{ #category : #private }
GtsV2ContainerChecks >> subjectsOfClass: name type: type [
	| found |
	found := vocabulary at: name.
	(type isNil or: [ found isNil ]) ifTrue: [ ^ Set new ].
	^ (data subjects select: [ :subject | (data objectsOf: subject predicate: type) includes: found ]) asSet
]

{ #category : #private }
GtsV2ContainerChecks >> objects: node name: name [
	^ data objectsOf: node predicate: (vocabulary at: name)
]

{ #category : #private }
GtsV2ContainerChecks >> one: node name: name [
	| found |
	found := self objects: node name: name.
	^ found size = 1 ifTrue: [ found first ]
]

{ #category : #private }
GtsV2ContainerChecks >> inRange: term kind: kind [
	"Whether an object is in a range of PF-container 3.2 to 3.4; the forms of a literal are judged by the pairs of VALUES and never by a lexical form (PF-container-11)."
	| isIri |
	isIri := data isIri: term.
	kind = #iri ifTrue: [ ^ isIri ].
	kind = #node ifTrue: [ ^ isIri or: [ data isBlank: term ] ].
	kind = #export ifTrue: [ ^ isIri and: [ exports includes: term ] ].
	kind = #kind ifTrue: [ ^ kinds includes: term ].
	kind = #time ifTrue: [ ^ (data valueKindOf: term) = 4 ].
	kind = #truth ifTrue: [ ^ (data valueKindOf: term) = 1 ].
	kind = #count ifTrue: [ ^ (data valueKindOf: term) = 2 ].
	kind = #octets ifTrue: [ ^ (data valueOf: term kind: 5) ifNil: [ false ] ifNotNil: [ :octets | octets size > 0 ] ].
	GtsV2EnvelopeError signal: 'unknown range ' , kind printString
]

{ #category : #private }
GtsV2ContainerChecks >> holds: subject properties: properties [
	properties do: [ :property |
		| found |
		found := self objects: subject name: property first.
		(found size < property second or: [ property third notNil and: [ found size > property third ] ]) ifTrue: [ ^ false ].
		(found allSatisfy: [ :term | self inRange: term kind: property fourth ]) ifFalse: [ ^ false ] ].
	^ true
]

{ #category : #private }
GtsV2ContainerChecks >> hasAny: subject names: names [
	^ names anySatisfy: [ :name | (self objects: subject name: name) notEmpty ]
]

{ #category : #private }
GtsV2ContainerChecks >> kindNameOf: observation [
	"The kind name of an observation with exactly one valid kind, or nil."
	| found |
	found := self one: observation name: 'kind'.
	found ifNil: [ ^ nil ].
	^ self class kindNames detect: [ :name | (vocabulary at: name) = found ] ifNone: [ nil ]
]

{ #category : #checking }
GtsV2ContainerChecks >> violationsChecks: checks [
	"The failing checks among the first `checks` as { check. count of judged items }. Check 14 judges one segment header and runs for each segment, not here."
	| chain defined current late found |
	chain := self chain.
	defined := chain notNil and: [ self exportPropertiesFailed = 0 and: [ self observationPropertiesFailed = 0 and: [ self observationDuplicate = 0 ] ] ].
	current := defined ifTrue: [ self currentOver: chain ] ifFalse: [ #(0 0 0) ].
	late := checks >= 15 ifTrue: [ self late ] ifFalse: [ #(0 0 0) ].
	found := OrderedCollection new.
	1 to: (checks min: 17) do: [ :check |
		| failed |
		check = 14 ifFalse: [
			failed := check caseOf: {
				[ 1 ] -> [ suppressFrames ].
				[ 2 ] -> [ self exportState ].
				[ 3 ] -> [ chain notNil ifTrue: [ 0 ] ifFalse: [ exports size max: 1 ] ].
				[ 4 ] -> [ self exportPropertiesFailed ].
				[ 5 ] -> [ self observationPropertiesFailed ].
				[ 6 ] -> [ self observationDuplicate ].
				[ 7 ] -> [ self kindContent ].
				[ 8 ] -> [ self graphShared ].
				[ 9 ] -> [ self graphOrphan ].
				[ 10 ] -> [ self blankShared ].
				[ 11 ] -> [ current first ].
				[ 12 ] -> [ current second ].
				[ 13 ] -> [ current third ].
				[ 15 ] -> [ late first ].
				[ 16 ] -> [ late second ].
				[ 17 ] -> [ late third ] }.
			failed > 0 ifTrue: [ found add: { check. failed } ] ] ].
	^ found
]

{ #category : #'check 2' }
GtsV2ContainerChecks >> exportState [
	^ exports count: [ :export |
		| found |
		found := data referentsOf: export.
		(found size = 1 and: [ found first first = #state ]) not ]
]

{ #category : #'check 3' }
GtsV2ContainerChecks >> chain [
	"The place of each export when the exports form one chain, or nil."
	| firsts named places first |
	firsts := exports select: [ :export | (self objects: export name: 'previousExport') isEmpty ].
	firsts size = 1 ifFalse: [ ^ nil ].
	first := firsts anyOne.
	named := Dictionary new.
	exports do: [ :export |
		(self objects: export name: 'previousExport') do: [ :earlier |
			named at: earlier put: (named at: earlier ifAbsent: [ 0 ]) + 1 ] ].
	(named anySatisfy: [ :times | times > 1 ]) ifTrue: [ ^ nil ].
	places := Dictionary new.
	exports do: [ :export |
		| walked at |
		walked := OrderedCollection with: export.
		at := export.
		[ at = first ] whileFalse: [
			| previous |
			previous := self objects: at name: 'previousExport'.
			(previous size ~= 1 or: [ (exports includes: previous first) not or: [ walked includes: previous first ] ]) ifTrue: [ ^ nil ].
			at := previous first.
			walked add: at ].
		places at: export put: walked size - 1 ].
	^ places
]

{ #category : #'check 4' }
GtsV2ContainerChecks >> exportPropertiesFailed [
	^ exports count: [ :export |
		(data isIri: export) not or: [ (self holds: export properties: self class exportProperties) not ] ]
]

{ #category : #'check 5' }
GtsV2ContainerChecks >> observationPropertiesFailed [
	| observationNames exportNames failed |
	observationNames := (self class observationProperties collect: [ :each | each first ]) , #('relationType').
	exportNames := self class exportProperties collect: [ :each | each first ].
	failed := 0.
	data subjects do: [ :subject |
		| wrong |
		(observations includes: subject)
			ifTrue: [
				| auxiliary relation |
				auxiliary := self objects: subject name: 'auxiliaryFor'.
				relation := self objects: subject name: 'relationType'.
				wrong := (self holds: subject properties: self class observationProperties) not
					or: [ relation size ~= (auxiliary isEmpty ifTrue: [ 0 ] ifFalse: [ 1 ])
					or: [ (relation allSatisfy: [ :item | self inRange: item kind: #octets ]) not ] ] ]
			ifFalse: [ wrong := self hasAny: subject names: observationNames ].
		(wrong not and: [ (exports includes: subject) not ]) ifTrue: [ wrong := self hasAny: subject names: exportNames ].
		wrong ifTrue: [ failed := failed + 1 ] ].
	^ failed
]

{ #category : #'check 6' }
GtsV2ContainerChecks >> observationDuplicate [
	| byPair |
	byPair := Dictionary new.
	observations do: [ :observation |
		| resources exportSet |
		resources := (self objects: observation name: 'resource') asSet asSortedCollection asArray.
		exportSet := (self objects: observation name: 'export') asSet asSortedCollection asArray.
		(resources notEmpty and: [ exportSet notEmpty ]) ifTrue: [
			(byPair at: { resources. exportSet } ifAbsentPut: [ OrderedCollection new ]) add: observation ] ].
	^ byPair inject: 0 into: [ :sum :found | found size > 1 ifTrue: [ sum + found size ] ifFalse: [ sum ] ]
]

{ #category : #'check 7' }
GtsV2ContainerChecks >> kindContent [
	| failed names |
	failed := 0.
	names := #('graph' 'status' 'contains' 'mediaType' 'entityTag' 'lastModified').
	observations do: [ :observation |
		| kind |
		kind := self kindNameOf: observation.
		kind ifNotNil: [
			| count found blob holds |
			count := Dictionary new.
			names do: [ :name | count at: name put: (self objects: observation name: name) size ].
			found := data referentsOf: observation.
			blob := found size = 1 and: [ found first first = #blob ].
			holds := kind caseOf: {
				[ 'RdfResource' ] -> [ (count at: 'graph') = 1 and: [ found isEmpty and: [ (count at: 'status') = 0 and: [ (count at: 'contains') = 0 ] ] ] ].
				[ 'NonRdfResource' ] -> [ (count at: 'graph') = 0 and: [ blob and: [ (count at: 'status') = 0 and: [ (count at: 'contains') = 0 and: [ (count at: 'mediaType') > 0 ] ] ] ] ].
				[ 'ContainerResource' ] -> [ (count at: 'graph') <= 1 and: [ found isEmpty and: [ (count at: 'status') = 0 ] ] ].
				[ 'Unreadable' ] -> [ (count at: 'graph') = 0 and: [ found isEmpty and: [ (count at: 'status') <= 1 and: [ (count at: 'contains') = 0 ] ] ] ] }
				otherwise: [ found isEmpty and: [ names allSatisfy: [ :name | (count at: name) = 0 ] ] ].
			holds ifFalse: [ failed := failed + 1 ] ] ].
	^ failed
]

{ #category : #'check 8' }
GtsV2ContainerChecks >> graphShared [
	| shared |
	shared := Set new.
	owners do: [ :found | found size > 1 ifTrue: [ shared addAll: found ] ].
	^ shared size
]

{ #category : #'check 9' }
GtsV2ContainerChecks >> graphOrphan [
	| graphs |
	graphs := Set new.
	data visibleLines do: [ :line | line last ifNotNil: [ :graph | graphs add: graph ] ].
	^ graphs count: [ :graph | (owners includesKey: graph) not ]
]

{ #category : #'check 10' }
GtsV2ContainerChecks >> blankShared [
	| naming places |
	naming := vocabulary at: 'graph'.
	places := Dictionary new.
	data visibleLines do: [ :line |
		| found excepted |
		found := Set new.
		(self slotsOf: line) do: [ :slot | self blanksOf: slot into: found ].
		excepted := (line first = #quad and: [ line last isNil and: [ naming notNil and: [ (line at: 3) = naming and: [
			(observations includes: (line at: 2)) and: [ data isBlank: (line at: 4) ] ] ] ] ])
			ifTrue: [ line at: 4 ].
		found do: [ :blank |
			blank = excepted ifFalse: [ (places at: blank ifAbsentPut: [ Set new ]) add: (line last ifNil: [ #default ]) ] ] ].
	^ places count: [ :graphs |
		graphs size > 1 and: [ graphs anySatisfy: [ :place | place ~~ #default and: [ owners includesKey: place ] ] ] ]
]

{ #category : #private }
GtsV2ContainerChecks >> slotsOf: line [
	"Every term slot of a line, the graph slot included."
	| terms |
	terms := line first = #graph
		ifTrue: [ #() ]
		ifFalse: [ line copyFrom: 2 to: line size - 1 ].
	^ line last isNil ifTrue: [ terms ] ifFalse: [ terms copyWith: line last ]
]

{ #category : #private }
GtsV2ContainerChecks >> blanksOf: root into: found [
	| pending |
	pending := OrderedCollection with: root.
	[ pending isEmpty ] whileFalse: [
		| term key |
		term := pending removeLast.
		key := data graph keyAt: term.
		key first = #blank ifTrue: [ found add: term ].
		key first = #triple ifTrue: [ pending addAll: key allButFirst ] ]
]

{ #category : #'checks 11 to 13' }
GtsV2ContainerChecks >> currentOver: chain [
	"The counts of checks 11 to 13 over the current observations (PF-container section 2)."
	| current latest lives children top reachable pending absent auxiliary containment |
	current := Dictionary new.
	observations asSortedCollection do: [ :observation |
		| resource export |
		resource := self one: observation name: 'resource'.
		export := self one: observation name: 'export'.
		(resource isNil or: [ export isNil or: [ (chain includesKey: export) not ] ]) ifFalse: [
			| place held |
			place := chain at: export.
			held := current at: resource ifAbsent: [ nil ].
			(held isNil or: [ place > held first ]) ifTrue: [ current at: resource put: { place. observation } ] ] ].
	absent := vocabulary at: 'Absent'.
	latest := Dictionary new.
	current keysAndValuesDo: [ :resource :pair | latest at: resource put: pair last ].
	lives := latest keys select: [ :resource | (self one: (latest at: resource) name: 'kind') ~= absent ].
	lives := lives asSet.
	auxiliary := lives count: [ :resource |
		(self latest: latest objects: resource name: 'auxiliaryFor') anySatisfy: [ :named | (self isLive: named in: latest absent: absent) not ] ].
	containment := lives count: [ :resource |
		(self latest: latest objects: resource name: 'contains') anySatisfy: [ :member | (latest includesKey: member) not ] ].
	children := Dictionary new.
	lives do: [ :resource |
		#('parent' 'auxiliaryFor') do: [ :name |
			(self latest: latest objects: resource name: name) do: [ :named |
				(children at: named ifAbsentPut: [ OrderedCollection new ]) add: resource ] ] ].
	top := nil.
	chain keysAndValuesDo: [ :export :place | (top isNil or: [ place > (chain at: top) ]) ifTrue: [ top := export ] ].
	reachable := top isNil ifTrue: [ Set new ] ifFalse: [ (self objects: top name: 'root') asSet ].
	pending := reachable asOrderedCollection.
	[ pending isEmpty ] whileFalse: [
		| holder reached |
		holder := pending removeLast.
		reached := (self latest: latest objects: holder name: 'contains') select: [ :member | lives includes: member ].
		(reached , (children at: holder ifAbsent: [ #() ])) do: [ :resource |
			(reachable includes: resource) ifFalse: [
				reachable add: resource.
				pending add: resource ] ] ].
	^ { auxiliary. containment. (lives count: [ :resource | (reachable includes: resource) not ]) }
]

{ #category : #private }
GtsV2ContainerChecks >> latest: latest objects: resource name: name [
	| observation |
	observation := latest at: resource ifAbsent: [ ^ #() ].
	^ self objects: observation name: name
]

{ #category : #private }
GtsV2ContainerChecks >> isLive: resource in: latest absent: absent [
	| observation |
	observation := latest at: resource ifAbsent: [ ^ false ].
	^ (self one: observation name: 'kind') ~= absent
]

{ #category : #'checks 15 to 17' }
GtsV2ContainerChecks >> late [
	"The counts of checks 15 to 17 against the graph state that each export names."
	| failed observed |
	failed := { Set new. Set new. Set new }.
	observed := Dictionary new.
	data subjects asSortedCollection do: [ :observation |
		(self objects: observation name: 'export') do: [ :export |
			(observed at: export ifAbsentPut: [ OrderedCollection new ]) add: observation ] ].
	exports asSortedCollection do: [ :export |
		(data referentsOf: export) do: [ :referent |
			referent first = #state ifTrue: [
				(self stateNamed: referent second) ifNotNil: [ :state |
					(observed at: export ifAbsent: [ #() ]) do: [ :observation |
						(self observation: observation late: state) ifTrue: [ failed first add: observation ].
						(self graph: observation late: state) ifTrue: [ failed second add: observation ].
						(self blob: observation late: state) ifTrue: [ failed third add: observation ] ] ] ] ] ].
	^ failed collect: [ :found | found size ]
]

{ #category : #'checks 15 to 17' }
GtsV2ContainerChecks >> stateNamed: identifier [
	^ states at: identifier ifAbsent: [
		| state |
		state := (content stateFoldOf: identifier) ifNotNil: [ :fold | GtsV2ContainerState file: data graph state: fold ].
		states at: identifier put: state.
		state ]
]

{ #category : #'checks 15 to 17' }
GtsV2ContainerChecks >> subjectOfTriple: triple [
	| key |
	key := data graph keyAt: triple.
	^ key first = #triple ifTrue: [ key second ]
]

{ #category : #'check 15' }
GtsV2ContainerChecks >> observation: observation late: state [
	"A line of PF-container section 2 (a) that the state does not hold."
	| reifiers |
	reifiers := Set new.
	data visibleLines do: [ :line |
		(line first = #reifierBinding and: [ line last isNil and: [ (self subjectOfTriple: (line at: 3)) = observation ] ])
			ifTrue: [ reifiers add: (line at: 2) ] ].
	data visibleLines do: [ :line |
		| named |
		line last isNil ifTrue: [
			named := line first caseOf: {
				[ #quad ] -> [ (line at: 2) = observation ].
				[ #reifierBinding ] -> [ (self subjectOfTriple: (line at: 3)) = observation ].
				[ #annotation ] -> [ reifiers includes: (line at: 2) ] }
				otherwise: [ false ].
			(named and: [ (state holds: line) not ]) ifTrue: [ ^ true ] ] ].
	^ false
]

{ #category : #'check 16' }
GtsV2ContainerChecks >> graph: observation late: state [
	"A line of the graphs that the observation names that the state does not hold."
	| names |
	names := (self objects: observation name: 'graph') asSet.
	^ data visibleLines anySatisfy: [ :line |
		line last notNil and: [ (names includes: line last) and: [ (state holds: line) not ] ] ]
]

{ #category : #'check 17' }
GtsV2ContainerChecks >> blob: observation late: state [
	"The blob binding, entry or completeness of an observation differs in the state."
	| local fileEntries |
	local := state ref: observation.
	fileEntries := Dictionary new.
	folded blobEntries do: [ :entry | fileEntries at: entry second put: entry ].
	(data referentsOf: observation) do: [ :referent |
		referent first = #blob ifTrue: [
			| name entry held |
			name := { referent second. referent third }.
			entry := state entryNamed: name.
			entry ifNil: [ ^ true ].
			held := fileEntries at: name ifAbsent: [ nil ].
			((state hasBinding: { local. referent }) not
				or: [ held isNil
				or: [ (self sameEntry: entry as: held) not
				or: [ entry first and: [ entry fifth = #incomplete ] ] ] ]) ifTrue: [ ^ true ] ] ].
	^ false
]

{ #category : #'check 17' }
GtsV2ContainerChecks >> sameEntry: left as: right [
	"Whether two blob set entries agree in presence, length and media types."
	^ left first = right first and: [ left third = right third and: [ left fourth = right fourth ] ]
]
