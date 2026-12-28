"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateHandoffVerifier,
	#superclass : #Object,
	#instVars : [ 'source', 'candidate', 'terms', 'result', 'work', 'meter', 'old', 'new', 'oldKey', 'newKey', 'ledgers', 'admittedAssets' ],
	#category : #'Gts-Core'
}

{ #category : #verification }
GtsV2StateHandoffVerifier class >> verify: source candidate: candidate terms: terms [
	"Apply the checks of P12 section 10 in order and stop at the first failure. source and candidate are GtsV2StateHandoffFile and terms a GtsV2StateHandoffTerms.

The verifier owns every check the procedure states: release admission and asset resolution, the slot inventory, P12-7 selection, the durability barrier, repeat verification and freeze against the admitted pins, the head comparison, key rotation, the lineage and mapping checks, both candidate banks and the candidate's freshness. Every release identifier, extent, pin, key, grant, head, asset name and field mapping comes from the caller; nothing in either file supplies that authority.

Answers a GtsV2StateHandoff that reports every dimension decided before the stop. A refused charge reports #capacity, the resource and its requested total. An unavailable page key reports source or keyRotation as #opaque. A mapping that needs a repeated field or a presence bit reports mapping as #unsupported. The operation writes no working byte and invokes no guest."
	^ (self source: source candidate: candidate terms: terms) verify
]

{ #category : #verification }
GtsV2StateHandoffVerifier class >> source: source candidate: candidate terms: terms [
	^ self new setSource: source candidate: candidate terms: terms
]

{ #category : #cloning }
GtsV2StateHandoffVerifier class >> checkClone: clone work: work [
	"Judge a writable clone, a GtsV2StateCloneCandidate, of a frozen image. A clone is valid when it starts a new instance at epoch zero without a migration, takes the admitted frozen image as its initial data and holds fresh key material. The lineage check of P12-3 against the source's admitted definition and frozen manifest decides whether it continues the source; a clone at epoch zero never does. The image validation charges work, a GtsV2StateWork, as the main path does and signals GtsV2StateCapacity at the first refused charge. Answers { verdict. continues } with the verdict #valid or #invalid."
	| d get |
	d := GtsV2StateRecord fields: (GtsV2StateRecord decodeDefinition: clone definition) size: 10.
	get := [ :pin | clone assets at: pin ifAbsent: [ GtsV2StateInvalid reason: 'unbound state asset' ] ].
	[ | keyId objects pages |
		GtsV2StateRecord require: ((d at: 1) = 'gts2 state' and: [ (GtsV2StateRecord number: (d at: 2)) = 1 ]).
		GtsV2StateRecord require: ((GtsV2StateRecord number: (d at: 4)) = 0 and: [ (d at: 10) = #(1) ]).
		GtsV2StateRecord require: (GtsV2StateRecord octets: (d at: 3)) ~= clone sourceInstance.
		GtsV2StateRecord require: (GtsV2StatePin parse: (d at: 7)) = (GtsV2StatePin of: clone frozen).
		keyId := GtsV2StateRecord octets: (GtsV2StateRecord
			fields: (GtsV2StateRecord fields: (d at: 9) size: 2) second size: 2) second.
		GtsV2StateRecord require: (keyId = clone key keyId and: [ keyId ~= clone sourceKey keyId ]).
		GtsV2StateRecord require: clone key secret ~= clone sourceKey secret.
		objects := (clone assets keys collect: [ :pin | pin digest ]) asSet.
		pages := d at: 8.
		GtsV2StateRecord require: pages isArray.
		GtsV2StateImage
			validate: clone frozen pages: pages
			schema: (get value: (GtsV2StatePin parse: (d at: 5)))
			layout: (get value: (GtsV2StatePin parse: (d at: 6)))
			asset: get objects: objects maxElements: (work limits at: #fields)
			debit: [ :resource :count | resource = 'fields' ifTrue: [ work debit: #fields count: count ] ] ]
		on: GtsV2StateInvalid
		do: [ :refusal | ^ { #invalid. false } ].
	^ [ GtsV2StateLayout checkLineage: d predecessor: clone predecessor get: get.
		{ #valid. true } ]
		on: GtsV2StateContinuation
		do: [ :refusal | { #valid. false } ]
]

{ #category : #initialization }
GtsV2StateHandoffVerifier >> setSource: sourceFile candidate: candidateFile terms: someTerms [
	source := sourceFile.
	candidate := candidateFile.
	terms := someTerms.
	result := GtsV2StateHandoff new.
	work := GtsV2StateWork limits: terms limits.
	meter := work meter.
	old := source admission.
	new := candidate admission.
	ledgers := { GtsV2StateLedgerCount over: old pageKey ledger. GtsV2StateLedgerCount over: new pageKey ledger }.
	oldKey := old pageKey withLedger: ledgers first.
	newKey := new pageKey withLedger: ledgers last
]

{ #category : #verification }
GtsV2StateHandoffVerifier >> verify [
	[ self check ] on: GtsV2StateCapacity do: [ :refused |
		result status: #capacity.
		result capacity: refused resource -> refused requested ].
	result keyUses: (ledgers inject: 0 into: [ :sum :each | sum + each uses ]).
	result charges: work totals.
	result workingBytesWritten: meter write.
	^ result
]

{ #category : #verification }
GtsV2StateHandoffVerifier >> check [
	| oldRaw oldLayout newRaw arrived freeze newLayout |
	"1. Admit the source and the candidate."
	oldRaw := self snapshotOf: source storage size: old length.
	oldLayout := self admitSource: oldRaw.
	oldLayout ifNil: [ ^ self ].
	newRaw := self snapshotOf: candidate storage size: new length.
	arrived := [ self admitCandidate: newRaw ]
		on: GtsV2StateInvalid
		do: [ :refusal | result completeness: #invalid. ^ self ].
	result completeness: arrived completeness.
	result sourceAssets: admittedAssets.
	arrived completeness = #verified ifFalse: [ ^ self ].
	result sourceAdmitted: (self inventoryOf: oldRaw layout: oldLayout admission: old).
	"Any uncertainty about the source withholds export and every effect."
	result sourceAdmitted ifFalse: [ ^ self ].
	"2. Freeze the source and compare it with the trusted head."
	freeze := self freezeSource: oldLayout.
	freeze ifNil: [ ^ self ].
	"3. Check the mapping in the separately admitted successor."
	newLayout := self admitSuccessor: newRaw release: arrived oldLayout: oldLayout freeze: freeze.
	newLayout ifNil: [ ^ self ].
	"4. Check the candidate's two banks and both decisions."
	self checkBanks: newRaw layout: newLayout freeze: freeze
]

{ #category : #admission }
GtsV2StateHandoffVerifier >> snapshotOf: storage size: size [
	| raw |
	raw := storage locked: false do: [ :file | file snapshot: size ].
	GtsV2StateRecord require: raw size = size.
	^ raw
]

{ #category : #admission }
GtsV2StateHandoffVerifier >> admitCandidate: raw [
	"The GtsV2StateRelease of the candidate's immutable prefix under its admission."
	^ GtsV2StateRelease
		admit: raw admission: new trust: terms trust view: terms view
		capacity: terms capacity work: work
]

{ #category : #admission }
GtsV2StateHandoffVerifier >> layoutOf: release admission: admission key: key predecessor: predecessor [
	^ release
		layoutOf: admission definition: (admission asset: 'definition') key: key
		revision: 2 predecessor: predecessor maxElements: (terms limits at: #fields)
		debit: [ :resource :count | resource = 'fields' ifTrue: [ work debit: #fields count: count ] ]
]

{ #category : #admission }
GtsV2StateHandoffVerifier >> admitSource: oldRaw [
	"The layout of the source, or nil after recording why it cannot be admitted."
	^ [ | released layout |
		released := GtsV2StateRelease
			admit: oldRaw admission: old trust: terms trust view: GtsV2StateView unrestricted
			capacity: terms capacity work: work.
		GtsV2StateRecord require: released completeness = #verified.
		admittedAssets := released assets.
		layout := self layoutOf: released admission: old key: oldKey predecessor: old predecessor.
		GtsV2StateRecord require: (layout size = old length and: [ layout epoch = old epoch ]).
		layout ]
		on: GtsV2StateOpaque, GtsV2StateInvalid, GtsV2StateUnsupported
		do: [ :refusal |
			result source: ((refusal isKindOf: GtsV2StateOpaque) ifTrue: [ #opaque ] ifFalse: [ #invalid ]).
			nil ]
]

{ #category : #admission }
GtsV2StateHandoffVerifier >> inventoryOf: raw layout: layout admission: admitted [
	"Compare each slot's extent, identifier and generation, outside the meter. The inventory is separate from metered recovery."
	| slots listing probe |
	slots := layout banks inject: #() into: [ :all :bank | all , bank ].
	listing := admitted slots.
	(slots size = listing size and: [ layout size = raw size ]) ifFalse: [ ^ false ].
	probe := GtsV2StateMeter
		read: raw size write: 0
		hashed: (terms limits at: #bytesHashed) crypto: (terms limits at: #cryptographicOperations).
	slots with: listing do: [ :slot :wanted | | opened |
		(slot offset = wanted offset and: [ slot end - slot offset = wanted length ]) ifFalse: [ ^ false ].
		opened := slot open: raw key: layout key meter: probe.
		opened ifNil: [ ^ false ].
		(opened last = wanted identifier
			and: [ (GtsV2StateLayout little: (opened first copyFrom: 1 to: 8)) = wanted generation ])
			ifFalse: [ ^ false ] ].
	^ layout terminalIdentifier = admitted terminalCommit
]

{ #category : #freezing }
GtsV2StateHandoffVerifier >> freezeSource: layout [
	"{ recovered state. frozen blobs. frozen manifest pin } when the source is current, otherwise nil after recording how the source stands."
	| markBytes markOpens |
	markBytes := meter openedBytes.
	markOpens := meter opened.
	[ | state blobs frozen |
		state := GtsV2StatePublication recover: source storage layout: layout meter: meter freeze: false.
		GtsV2StateRecord require: state generation = old generation.
		blobs := GtsV2StatePublication freezeBlobs: source storage layout: layout meter: meter.
		result selectionOpens: { meter openedBytes - markBytes. meter opened - markOpens }.
		GtsV2StateRecord require: blobs first = state image.
		terms history ifNotNil: [ :history | self checkHistory: history layout: layout state: state ].
		frozen := GtsV2StatePin digest: (layout digestOf: blobs last meter: meter) length: blobs last size.
		GtsV2StateRecord require: frozen = old manifest.
		GtsV2StateRecord require: (GtsV2StatePin digest: (layout digestOf: blobs first meter: meter) length: blobs first size) = old selectedImage.
		result frozen: blobs.
		result source: ((GtsV2StateHead instance: layout instance epoch: layout epoch generation: state generation manifest: frozen)
			compare: terms head).
		result source = #current ifTrue: [ ^ { state. blobs. frozen } ] ]
		on: GtsV2StateIndeterminate, GtsV2StateInvalid, GtsV2StateIncomplete
		do: [ :refusal |
			result source: ((refusal isKindOf: GtsV2StateIndeterminate) ifTrue: [ #indeterminate ] ifFalse: [ #invalid ]) ].
	^ nil
]

{ #category : #freezing }
GtsV2StateHandoffVerifier >> checkHistory: history layout: layout state: state [
	"Require each intact decision to commit to the request that the application derives."
	| bodies |
	bodies := history value: layout value: state.
	GtsV2StateRecord require: (bodies size = state decisions size and: [ bodies size = 2 ]).
	state decisions with: bodies do: [ :decision :body |
		GtsV2StateRecord require: decision last = (layout digestOf: body meter: meter) ]
]

{ #category : #successor }
GtsV2StateHandoffVerifier >> admitSuccessor: newRaw release: arrived oldLayout: oldLayout freeze: freeze [
	"The layout of the candidate, or nil after recording why it cannot be admitted."
	| arriving bound predecessor layout |
	arriving := arrived assets.
	(oldKey secret = newKey secret or: [ oldKey keyId = newKey keyId ]) ifTrue: [
		result keyRotation: #invalid.
		^ nil ].
	result keyRotation: #verified.
	work debit: #pages count: oldLayout pages size.
	bound := [ :pin | arriving at: pin ifAbsent: [ GtsV2StateInvalid reason: 'unbound state asset' ] ].
	predecessor := { old asset: 'definition'. freeze last }.
	"The lineage check decides the continuation before anything else of the successor is judged."
	[ GtsV2StateLayout
		checkLineage: (GtsV2StateRecord fields: (GtsV2StateRecord decodeDefinition: (bound value: (new asset: 'definition'))) size: 10)
		predecessor: predecessor get: bound ]
		on: GtsV2StateInvalid
		do: [ :refusal |
			(refusal isKindOf: GtsV2StateContinuation)
				ifTrue: [ result continuation: #invalid ]
				ifFalse: [ result completeness: #invalid ].
			^ nil ].
	result continuation: #verified.
	layout := [ self layoutOf: arrived admission: new key: newKey predecessor: predecessor ]
		on: GtsV2StateOpaque, GtsV2StateInvalid
		do: [ :refusal |
			(refusal isKindOf: GtsV2StateOpaque)
				ifTrue: [ result keyRotation: #opaque ]
				ifFalse: [
					(refusal isKindOf: GtsV2StateMigration)
						ifTrue: [ result mapping: #invalid ]
						ifFalse: [ result completeness: #invalid ] ].
			^ nil ].
	work debit: #pages count: layout pages size.
	^ (self mappingHolds: oldLayout layout: layout arriving: arriving freeze: freeze)
		ifTrue: [ layout ]
		ifFalse: [ nil ]
]

{ #category : #successor }
GtsV2StateHandoffVerifier >> mappingHolds: oldLayout layout: layout arriving: arriving freeze: freeze [
	| holds |
	holds := [ | mapped |
		GtsV2StateRecord require: terms mapping notNil.
		GtsV2StateRecord require: (new asset: 'previous') = (old asset: 'definition').
		GtsV2StateRecord require: (arriving at: (new asset: 'manifest') ifAbsent: [ nil ]) = freeze second last.
		GtsV2StateRecord require: (arriving at: (new asset: 'frozen') ifAbsent: [ nil ]) = freeze second first.
		mapped := self mapImage: freeze second first from: oldLayout to: layout.
		layout checkValues: mapped.
		mapped = layout initial
			and: [ (GtsV2StatePin digest: (layout digestOf: mapped meter: meter) length: mapped size) = new selectedImage ] ]
		on: GtsV2StateInvalid, GtsV2StateUnsupported
		do: [ :refusal |
			(refusal isKindOf: GtsV2StateUnsupported) ifTrue: [
				result mapping: #unsupported.
				^ false ].
			false ].
	result mapping: (holds ifTrue: [ #verified ] ifFalse: [ #invalid ]).
	^ holds
]

{ #category : #successor }
GtsV2StateHandoffVerifier >> mapImage: image from: oldLayout to: layout [
	"Apply the authorized mapping to the old image. Signals GtsV2StateUnsupported for a field that is repeated or carries presence, which the mapping does not convert."
	| output |
	output := ByteArray new: layout initial size.
	terms mapping do: [ :row | | before after value |
		before := oldLayout fields at: row source ifAbsent: [ GtsV2StateInvalid reason: 'mapped field' ].
		after := layout fields at: row target ifAbsent: [ GtsV2StateInvalid reason: 'mapped field' ].
		(before count = 1 and: [ after count = 1 and: [ after presence isNil ] ])
			ifFalse: [ ^ GtsV2StateUnsupported new signal: 'mapped field shape' ].
		value := before decode: image at: 0.
		GtsV2StateRecord require: (value isKindOf: ByteArray).
		row publish ifNotNil: [ :name | | pin |
			pin := new asset: name.
			meter debit: { #hashed -> value size. #crypto -> 1 }.
			GtsV2StateRecord require: (GtsV2StatePin of: value) = pin.
			value := pin digest ].
		GtsV2StateRecord require: (value size * 8 = after width and: [ after start \\ 8 = 0 ]).
		output replaceFrom: after start // 8 + 1 to: after start // 8 + value size with: value startingAt: 1 ].
	^ output
]

{ #category : #banks }
GtsV2StateHandoffVerifier >> checkBanks: newRaw layout: layout freeze: freeze [
	| markBytes markOpens selections product successor fresh current |
	result successorAdmitted: (self inventoryOf: newRaw layout: layout admission: new).
	(result successorAdmitted and: [ layout size = new length ]) ifFalse: [
		result successorAdmitted: false.
		result initialization: #invalid.
		^ self ].
	markBytes := meter openedBytes.
	markOpens := meter opened.
	selections := [ self initializationOf: layout ]
		on: GtsV2StateIndeterminate, GtsV2StateInvalid, GtsV2StateIncomplete
		do: [ :refusal |
			result initialization: ((refusal isKindOf: GtsV2StateIndeterminate) ifTrue: [ #indeterminate ] ifFalse: [ #invalid ]).
			^ self ].
	result candidateOpens: { meter openedBytes - markBytes. meter opened - markOpens }.
	(selections anySatisfy: [ :each | each ~= 0 ]) ifTrue: [
		result initialization: #invalid.
		^ self ].
	result initialization: #verified.
	result selectedBank: { freeze first selection. selections first }.
	"5. Report. A separate trusted head alone establishes the candidate's currency."
	product := GtsV2StateWork limits: terms limits.
	successor := (GtsV2StatePublication freezeBlobs: candidate storage layout: layout meter: product meter) last.
	fresh := GtsV2StatePin of: successor.
	fresh = new manifest ifFalse: [
		result initialization: #invalid.
		^ self ].
	result export: true.
	result successorFreshness: ((GtsV2StateHead instance: layout instance epoch: layout epoch generation: 0 manifest: fresh)
		compare: terms successorHead).
	"Withhold every dependent effect unless the candidate is current."
	current := result successorFreshness = #current and: [ result sourceAdmitted and: [ result successorAdmitted ] ].
	result dependentEffects: (current ifTrue: [ terms effects ] ifFalse: [ 0 ])
]

{ #category : #banks }
GtsV2StateHandoffVerifier >> initializationOf: layout [
	"Verify both banks and both decisions, which selected-page recovery cannot. Answers the selection of each decision. Signals GtsV2StateIndeterminate when the barrier fails."
	| raw opened pages ids bits image directory |
	raw := candidate storage locked: false do: [ :file |
		[ file flush ] on: GtsV2StateIo do: [ :failure | GtsV2StateIndeterminate reason: 'initialization barrier' ].
		meter debit: { #read -> layout size }.
		file snapshot: layout size ].
	layout verifyStructure: raw.
	opened := layout banks collect: [ :bank |
		bank collect: [ :slot |
			(slot open: raw key: layout key meter: meter) ifNil: [ GtsV2StateInvalid reason: 'slot integrity' ] ] ].
	pages := layout parts: layout initial.
	ids := OrderedCollection new.
	opened doWithIndex: [ :slots :which |
		pages doWithIndex: [ :page :index |
			GtsV2StateRecord require: (slots at: index) first = ((ByteArray new: 8) , page).
			which = 1 ifTrue: [ ids add: (slots at: index) last ] ] ].
	bits := ByteArray new: pages size + 7 // 8.
	image := layout digestOf: layout initial meter: meter.
	directory := layout digestOf: (ids inject: bits into: [ :all :id | all , id ]) meter: meter.
	^ opened collect: [ :slots | | body |
		body := slots last first.
		GtsV2StateRecord require: (body size = (136 + bits size) and: [ ((body copyFrom: 1 to: 8) allSatisfy: [ :byte | byte = 0 ]) ]).
		GtsV2StateRecord require: ((body copyFrom: 9 to: 40) = image and: [ (body copyFrom: 41 to: 104) allSatisfy: [ :byte | byte = 0 ] ]).
		GtsV2StateRecord require: ((body copyFrom: 105 to: 136) = directory and: [ (body copyFrom: 137 to: body size) = bits ]).
		GtsV2StateLayout little: (body copyFrom: 137 to: body size) ]
]
