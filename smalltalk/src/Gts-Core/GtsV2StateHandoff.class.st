"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateHandoff,
	#superclass : #Object,
	#instVars : [ 'sourceAdmitted', 'successorAdmitted', 'source', 'continuation', 'mapping', 'completeness', 'keyRotation', 'initialization', 'successorFreshness', 'selectedBank', 'export', 'status', 'capacity', 'keyUses', 'dependentEffects', 'guestInvocations', 'workingBytesWritten', 'charges', 'frozen', 'sourceAssets', 'selectionOpens', 'candidateOpens' ],
	#category : #'Gts-Core'
}

{ #category : #initialization }
GtsV2StateHandoff >> initialize [
	super initialize.
	sourceAdmitted := false.
	successorAdmitted := false.
	export := false.
	status := #complete.
	keyUses := 0.
	dependentEffects := 0.
	guestInvocations := 0.
	workingBytesWritten := 0.
	charges := Dictionary new.
	sourceAssets := Dictionary new.
	selectionOpens := { 0. 0 }.
	candidateOpens := { 0. 0 }
]

{ #category : #accessing }
GtsV2StateHandoff >> sourceAdmitted [
	"Whether the source's slot inventory matched its admission."
	^ sourceAdmitted
]

{ #category : #accessing }
GtsV2StateHandoff >> sourceAdmitted: value [
	sourceAdmitted := value
]

{ #category : #accessing }
GtsV2StateHandoff >> successorAdmitted [
	"Whether the candidate's slot inventory matched its admission."
	^ successorAdmitted
]

{ #category : #accessing }
GtsV2StateHandoff >> successorAdmitted: value [
	successorAdmitted := value
]

{ #category : #accessing }
GtsV2StateHandoff >> source [
	"How the source stands: #current, #stale, #unknown, #invalid, #opaque or #indeterminate; nil when never decided."
	^ source
]

{ #category : #accessing }
GtsV2StateHandoff >> source: value [
	source := value
]

{ #category : #accessing }
GtsV2StateHandoff >> continuation [
	"#verified or #invalid; nil when never decided."
	^ continuation
]

{ #category : #accessing }
GtsV2StateHandoff >> continuation: value [
	continuation := value
]

{ #category : #accessing }
GtsV2StateHandoff >> mapping [
	"#verified, #invalid or #unsupported; nil when never decided."
	^ mapping
]

{ #category : #accessing }
GtsV2StateHandoff >> mapping: value [
	mapping := value
]

{ #category : #accessing }
GtsV2StateHandoff >> completeness [
	"The completeness of the candidate's assets: #verified, #opaque, #unavailable, #incomplete or #invalid; nil when never decided."
	^ completeness
]

{ #category : #accessing }
GtsV2StateHandoff >> completeness: value [
	completeness := value
]

{ #category : #accessing }
GtsV2StateHandoff >> keyRotation [
	"#verified, #invalid or #opaque; nil when never decided."
	^ keyRotation
]

{ #category : #accessing }
GtsV2StateHandoff >> keyRotation: value [
	keyRotation := value
]

{ #category : #accessing }
GtsV2StateHandoff >> initialization [
	"#verified, #invalid or #indeterminate for the candidate's two banks; nil when never decided."
	^ initialization
]

{ #category : #accessing }
GtsV2StateHandoff >> initialization: value [
	initialization := value
]

{ #category : #accessing }
GtsV2StateHandoff >> successorFreshness [
	"How the candidate stands against its own trusted head: #current, #stale, #unknown or #invalid; nil when never decided."
	^ successorFreshness
]

{ #category : #accessing }
GtsV2StateHandoff >> successorFreshness: value [
	successorFreshness := value
]

{ #category : #accessing }
GtsV2StateHandoff >> selectedBank [
	"The selection of the source and the selection of the candidate's first bank, as { source. candidate }; nil when never decided."
	^ selectedBank
]

{ #category : #accessing }
GtsV2StateHandoff >> selectedBank: value [
	selectedBank := value
]

{ #category : #accessing }
GtsV2StateHandoff >> export [
	"True only when the whole handoff verified through the candidate's initialization. The candidate's own currency gates only dependentEffects."
	^ export
]

{ #category : #accessing }
GtsV2StateHandoff >> export: value [
	export := value
]

{ #category : #accessing }
GtsV2StateHandoff >> status [
	"#complete, or #capacity after a refused charge."
	^ status
]

{ #category : #accessing }
GtsV2StateHandoff >> status: value [
	status := value
]

{ #category : #accessing }
GtsV2StateHandoff >> capacity [
	"The resource name and the requested total of a refused charge as an Association, or nil."
	^ capacity
]

{ #category : #accessing }
GtsV2StateHandoff >> capacity: value [
	capacity := value
]

{ #category : #accessing }
GtsV2StateHandoff >> keyUses [
	"The reservations that preceded each use of a page secret, across both files."
	^ keyUses
]

{ #category : #accessing }
GtsV2StateHandoff >> keyUses: value [
	keyUses := value
]

{ #category : #accessing }
GtsV2StateHandoff >> dependentEffects [
	"The dependent effects that wait on a switch and are released; zero unless the candidate is current."
	^ dependentEffects
]

{ #category : #accessing }
GtsV2StateHandoff >> dependentEffects: value [
	dependentEffects := value
]

{ #category : #accessing }
GtsV2StateHandoff >> guestInvocations [
	"The guest invocations; the operation invokes no guest."
	^ guestInvocations
]

{ #category : #accessing }
GtsV2StateHandoff >> guestInvocations: value [
	guestInvocations := value
]

{ #category : #accessing }
GtsV2StateHandoff >> workingBytesWritten [
	"The working bytes written; the operation writes none."
	^ workingBytesWritten
]

{ #category : #accessing }
GtsV2StateHandoff >> workingBytesWritten: value [
	workingBytesWritten := value
]

{ #category : #accessing }
GtsV2StateHandoff >> charges [
	"The totals of the pass, a Dictionary keyed by the names of GtsV2StateLimits class>>names."
	^ charges
]

{ #category : #accessing }
GtsV2StateHandoff >> charges: value [
	charges := value
]

{ #category : #accessing }
GtsV2StateHandoff >> frozen [
	"The observation of the source as { image. manifest }, or nil."
	^ frozen
]

{ #category : #accessing }
GtsV2StateHandoff >> frozen: value [
	frozen := value
]

{ #category : #accessing }
GtsV2StateHandoff >> sourceAssets [
	"A Dictionary from the GtsV2StatePin of each asset of the source release to its body."
	^ sourceAssets
]

{ #category : #accessing }
GtsV2StateHandoff >> sourceAssets: value [
	sourceAssets := value
]

{ #category : #accessing }
GtsV2StateHandoff >> selectionOpens [
	"Protected payload bytes and successful opens of the source selection as { bytes. opens }."
	^ selectionOpens
]

{ #category : #accessing }
GtsV2StateHandoff >> selectionOpens: value [
	selectionOpens := value
]

{ #category : #accessing }
GtsV2StateHandoff >> candidateOpens [
	"Protected payload bytes and successful opens of the candidate's two banks as { bytes. opens }."
	^ candidateOpens
]

{ #category : #accessing }
GtsV2StateHandoff >> candidateOpens: value [
	candidateOpens := value
]
