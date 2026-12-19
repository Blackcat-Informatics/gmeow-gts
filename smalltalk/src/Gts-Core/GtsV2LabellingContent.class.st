"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2LabellingContent,
	#superclass : #Object,
	#instVars : [ 'report' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2LabellingContent class >> on: aWireFindings [
	"The folds that the labelling reads, rebuilt from the content a wire read kept of its segments."
	^ self new setReport: aWireFindings
]

{ #category : #initialization }
GtsV2LabellingContent >> setReport: aWireFindings [
	report := aWireFindings.
	^ self
]

{ #category : #accessing }
GtsV2LabellingContent >> readableOrdinals [
	^ (0 to: report segmentCount - 1) select: [ :ordinal | (report openerFieldsAt: ordinal) second size = 2 ]
]

{ #category : #folding }
GtsV2LabellingContent >> ownFoldOf: ordinal [
	"The fold of one segment alone: its blank nodes carry the segment number 0 and only the values it declares are visible (P3 5.1)."
	^ self foldOver: { ordinal } own: true
]

{ #category : #folding }
GtsV2LabellingContent >> fileFold [
	^ self foldOver: self readableOrdinals own: false
]

{ #category : #folding }
GtsV2LabellingContent >> foldOver: ordinals own: own [
	^ self foldOver: ordinals own: own through: nil
]

{ #category : #folding }
GtsV2LabellingContent >> stateFoldOf: identifier [
	"The fold of the graph state that a commit identifier names (PF-container 3): the segments of the run of the first commit that names it, up to and including that commit, or nil when no state exists."
	| commit |
	commit := report stateCommitOf: identifier.
	commit ifNil: [ ^ nil ].
	^ self foldOver: ((report runStartAt: commit first) to: commit first) own: false through: commit
]

{ #category : #folding }
GtsV2LabellingContent >> foldOver: ordinals own: own through: boundary [
	"The fold of the segments in the order given; with a boundary { ordinal. position } the frames of the segment at the boundary count only up to and including the frame at its position, and a refused recipe stands as unchecked only when its last unit lies before it."
	| graph size triples declarations entries records frames |
	graph := GtsV2LabellingGraph new.
	size := 0.
	triples := Dictionary new.
	ordinals do: [ :ordinal |
		size := size + (self replay: ordinal into: graph own: own triples: triples through: boundary) ].
	declarations := ordinals gather: [ :ordinal | self declarationsOf: ordinal through: boundary ].
	size := size + declarations size.
	frames := OrderedCollection new.
	(report labellingRecordFrames select: [ :frame | (ordinals includes: frame first) and: [ self includes: frame first position: frame second through: boundary ] ]) do: [ :frame |
		size := size + (self sizeOfRecordFrame: frame triples: (triples at: frame first ifAbsent: [ Dictionary new ])).
		frames add: (own ifTrue: [ frame copy at: 1 put: 0; yourself ] ifFalse: [ frame ]) ].
	entries := self blobEntriesOf: declarations.
	records := GtsV2LabellingRecords new.
	records fold: frames over: graph scope: (self scopeOver: ordinals own: own graph: graph blobs: entries).
	^ GtsV2LabellingFolded graph: graph records: records typedValues: (self typedValuesOf: graph) blobs: entries size: size
]

{ #category : #folding }
GtsV2LabellingContent >> includes: ordinal position: position through: boundary [
	^ boundary isNil or: [ ordinal < boundary first or: [ ordinal = boundary first and: [ position <= boundary last ] ] ]
]

{ #category : #folding }
GtsV2LabellingContent >> positionOfGraphEntry: entry [
	"The position of a graph frame entry of a segment, or nil for an entry that belongs to no frame of the replay."
	| kind |
	kind := entry first.
	(kind = #reserve or: [ kind = #terms ]) ifTrue: [ ^ entry at: 2 ].
	kind = #rows ifTrue: [ ^ entry at: 4 ].
	^ nil
]

{ #category : #folding }
GtsV2LabellingContent >> replay: ordinal into: graph own: own triples: triples [
	^ self replay: ordinal into: graph own: own triples: triples through: nil
]

{ #category : #folding }
GtsV2LabellingContent >> replay: ordinal into: graph own: own triples: triples through: boundary [
	"Resolve the graph frames of a segment in item order against its dictionary, as the read does, and answer the folded size they contribute (P3 6.1)."
	| terms content index reserved size |
	terms := graph termsOf: (own ifTrue: [ 0 ] ifFalse: [ ordinal ]).
	content := report labellingContentAt: ordinal.
	index := self valueIndexOver: (own ifTrue: [ { ordinal } ] ifFalse: [ boundary ifNil: [ self readableOrdinals ] ifNotNil: [ (report runStartAt: boundary first) to: boundary first ] ]).
	reserved := triples at: ordinal put: Dictionary new.
	size := 0.
	((content at: #graph) select: [ :entry |
		(self positionOfGraphEntry: entry) ifNil: [ true ] ifNotNil: [ :at | self includes: ordinal position: at through: boundary ] ]) do: [ :entry |
		| kind |
		kind := entry first.
		kind = #reserve ifTrue: [ terms reserve: (entry at: 3) ].
		kind = #terms ifTrue: [
			| base wires |
			base := terms nextId.
			wires := terms wireTermsOf: (entry at: 4).
			wires doWithIndex: [ :wire :offset |
				wire first >= 6 ifTrue: [ size := size + 1 ].
				wire first = 4 ifTrue: [ reserved at: base + offset - 1 put: wire fourth ] ].
			terms addWireTerms: wires
				values: (self valueBlockOver: index ordinal: ordinal position: (entry at: 2))
				inDoubt: (entry at: 5) canonical: (entry at: 6) ].
		kind = #rows ifTrue: [
			| result |
			size := size + (entry at: 3) first size.
			result := terms resolveCountedRows: (entry at: 3) type: (entry at: 2) hiddenBefore: (entry at: 6) inDoubt: (entry at: 7).
			(result second includes: #opaque) ifTrue: [ graph noteHeld ].
			result first with: result third do: [ :row :count | graph addRow: row count: count ] ] ].
	^ size + (reserved values count: [ :object | reserved includesKey: object ])
]

{ #category : #folding }
GtsV2LabellingContent >> sizeOfRecordFrame: frame triples: reserved [
	| size |
	size := frame third size.
	frame third do: [ :entry |
		entry second do: [ :leaf |
			leaf allButLast do: [ :instruction |
				(instruction first = 3 or: [ instruction first = 1 and: [ reserved includesKey: instruction second ] ])
					ifTrue: [ size := size + 1 ] ] ] ].
	^ size
]

{ #category : #values }
GtsV2LabellingContent >> valueIndexOver: ordinals [
	"The first declaration and the first verified rebuild of each value, in file order, of the segments that see each other."
	| index |
	index := Dictionary new.
	ordinals do: [ :ordinal |
		((report labellingContentAt: ordinal) at: #values) do: [ :value |
			| entry |
			entry := index at: { value first. value second } ifAbsentPut: [ Array new: 2 ].
			entry first ifNil: [ entry at: 1 put: { ordinal. value third } ].
			(entry second isNil and: [ value fourth first = 1 ]) ifTrue: [
				entry at: 2 put: { ordinal. value third. (ByteArray streamContents: [ :stream |
					value fourth fourth do: [ :part | stream nextPutAll: part ] ]) } ] ] ].
	^ index
]

{ #category : #values }
GtsV2LabellingContent >> valueBlockOver: index ordinal: ordinal position: position [
	"The rebuilt octets of a value as the frame at a position sees them: nil where declared and not rebuilt, #absent where nothing before declares it."
	^ [ :digest :length |
		| entry |
		entry := index at: { digest. length } ifAbsent: [ nil ].
		(entry isNil or: [ (self is: entry first before: ordinal position: position) not ])
			ifTrue: [ #absent ]
			ifFalse: [
				(entry second notNil and: [ self is: entry second before: ordinal position: position ])
					ifTrue: [ entry second third ]
					ifFalse: [ nil ] ] ]
]

{ #category : #values }
GtsV2LabellingContent >> is: location before: ordinal position: position [
	^ location first < ordinal or: [ location first = ordinal and: [ location second < position ] ]
]

{ #category : #values }
GtsV2LabellingContent >> typedValuesOf: graph [
	"The distinct typed values of the dictionaries of a fold as { pooled term. kind }."
	| found |
	found := Set new.
	graph dictionaries do: [ :terms | found addAll: terms typedValues ].
	^ found asArray
]

{ #category : #blobs }
GtsV2LabellingContent >> declarationsOf: ordinal [
	^ self declarationsOf: ordinal through: nil
]

{ #category : #blobs }
GtsV2LabellingContent >> declarationsOf: ordinal through: boundary [
	"The blob declarations of a segment as { name. length. media type or nil. state. source or nil }, the name being { algorithm. digest }, the state one of #complete, #incomplete, #unchecked and #external (P4), and the source of a complete declaration a block answering the bytes that the read verified or rebuilt."
	| content result |
	content := report labellingContentAt: ordinal.
	result := OrderedCollection new.
	((content at: #blobs) select: [ :frame | self includes: ordinal position: frame first through: boundary ]) do: [ :frame |
		frame second doWithIndex: [ :member :index |
			| kind |
			kind := member first.
			kind = 0 ifTrue: [ result add: { { 1. member second }. member third. (member at: 6). #external. nil } ].
			kind = 2 ifTrue: [
				| verified |
				verified := (GtsBlake3 deriveWith: 'gts2 unit' bytes: member fourth) = member second.
				result add: { { 1. member second }. member third. (member at: 6).
					(verified ifTrue: [ #complete ] ifFalse: [ #incomplete ]).
					(verified ifTrue: [ [ member fourth ] ]) } ].
			kind = 3 ifTrue: [
				| record |
				record := self rebuildOfRecipeAt: frame first member: (frame third ifTrue: [ index - 1 ]) in: content.
				result add: { { 1. member second }. member third. (member at: 6).
					(self stateOfRecipe: record ordinal: ordinal through: boundary).
					((record notNil and: [ record second = 1 ]) ifTrue: [
						[ ByteArray streamContents: [ :stream | record fourth do: [ :part | stream nextPutAll: part ] ] ] ]) } ] ] ].
	^ result
]

{ #category : #blobs }
GtsV2LabellingContent >> stateOfRecipe: record ordinal: ordinal through: boundary [
	"The state of a recipe declaration from its rebuild record, or nil when the read ran no rebuild. In a graph state a refused rebuild stays unchecked only when every unit it names lies before the commit; otherwise the declaration is incomplete."
	record ifNil: [ ^ #unchecked ].
	(boundary notNil and: [ record second = 3 ]) ifTrue: [
		^ (record size > 4 and: [ record fifth notNil and: [ ordinal < boundary first or: [ ordinal = boundary first and: [ record fifth < boundary last ] ] ] ])
			ifTrue: [ #unchecked ]
			ifFalse: [ #incomplete ] ].
	^ #(#complete #incomplete #unchecked) at: record second
]

{ #category : #blobs }
GtsV2LabellingContent >> rebuildOfRecipeAt: position member: memberIndex in: content [
	"The rebuild record of a recipe member, or nil when the read ran no rebuild for it."
	| found |
	found := (content at: #rebuilds) at: position ifAbsent: [ ^ nil ].
	^ found first detect: [ :each | each first = memberIndex ] ifNone: [ nil ]
]

{ #category : #blobs }
GtsV2LabellingContent >> blobEntriesOf: declarations [
	"The blob entries as { present. name. length. media types. state. source or nil }, sorted by the encoding of the name (P4). The state is the one of blob_set: complete, else unchecked, else incomplete, else external; the source answers the bytes of the first complete declaration."
	| byName names |
	byName := Dictionary new.
	declarations do: [ :declaration | (byName at: declaration first ifAbsentPut: [ OrderedCollection new ]) add: declaration ].
	names := byName keys asArray collect: [ :name | { GtsCborWriter encode: name. name } ].
	names := names asSortedCollection: [ :left :right | (GtsCose compareBytes: left first with: right first) <= 0 ].
	^ names asArray collect: [ :each |
		| group states media state |
		group := byName at: each second.
		states := group collect: [ :declaration | declaration fourth ].
		media := (group collect: [ :declaration | declaration third ]) reject: [ :text | text isNil ].
		media := (media asSet asArray collect: [ :text | { GtsCborWriter encode: text. text } ])
			asSortedCollection: [ :left :right | (GtsCose compareBytes: left first with: right first) <= 0 ].
		state := #(#complete #unchecked #incomplete) detect: [ :candidate | states includes: candidate ] ifNone: [ #external ].
		{ (states anySatisfy: [ :each | each ~~ #external ]). each second. (group inject: SmallInteger maxVal into: [ :least :declaration | least min: declaration second ]).
			(media asArray collect: [ :pair | pair second ]). state.
			(group detect: [ :declaration | declaration fourth = #complete ] ifNone: [ nil ]) ifNotNil: [ :declaration | declaration fifth ] } ]
]

{ #category : #records }
GtsV2LabellingContent >> scopeOver: ordinals own: own graph: graph blobs: entries [
	"The scope of the records of a fold (P3 6.4): the dictionaries, the holders of each frame identifier and the declared referents."
	| dictionaries holders frames commits scope |
	dictionaries := Dictionary new.
	holders := Dictionary new.
	frames := Set new.
	commits := Set new.
	ordinals do: [ :ordinal |
		| key |
		key := own ifTrue: [ 0 ] ifFalse: [ ordinal ].
		(graph hasSegment: key) ifTrue: [
			dictionaries at: key put: (graph termsOf: key).
			(report labellingIdentifierLists at: ordinal + 1) do: [ :each |
				frames add: each first.
				each second ifTrue: [ commits add: each first ].
				each third ifFalse: [
					| owners |
					owners := holders at: each first ifAbsentPut: [ OrderedCollection new ].
					(owners size < 2 and: [ owners isEmpty or: [ owners last ~= key ] ]) ifTrue: [ owners add: key ] ] ] ] ].
	scope := Dictionary new.
	scope at: #dictionaries put: dictionaries; at: #holders put: holders;
		at: #blobs put: (entries collect: [ :entry | entry second second ]) asSet;
		at: #frames put: frames; at: #commits put: commits;
		at: #state put: [ :identifier | own not and: [ report labellingValidCommits includes: identifier ] ].
	^ scope
]
