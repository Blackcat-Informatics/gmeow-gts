Extension { #name : #GtsV2WireFindings }

{ #category : #'*Gts-Core' }
GtsV2WireFindings >> labellingContentAt: ordinal [
	"What the labelling replays of the segment at an ordinal: a Dictionary with #graph (the graph frame entries in item order, each as the fold of the read resolves them: { #reserve. position. runs }, { #terms. position. offset. payload. inDoubt. canonical }, { #rows. frame type. columns. position. offset. hiddenBefore. inDoubt } or { #records. record frame }), #blobs (the blob frames as { position. members. pack. offset. length }), #values (the value declarations as { digest. length. position. rebuild }) and #rebuilds (the blob fold result of the segment)."
	^ self labellingSubject retainedContentAt: ordinal
]

{ #category : #'*Gts-Core' }
GtsV2WireFindings >> labellingRecordFrames [
	"The record frames of the read as { segment ordinal. position. entries. term limit. hidden before. in doubt. offset }."
	^ self labellingSubject retainedRecordFrames
]

{ #category : #'*Gts-Core' }
GtsV2WireFindings >> labellingIdentifierLists [
	"The identifiers of the frames of each segment as { identifier. whether a commit. whether the link is broken }."
	^ self labellingSubject retainedIdentifierLists
]

{ #category : #'*Gts-Core' }
GtsV2WireFindings >> labellingValidCommits [
	^ self labellingSubject retainedValidCommits
]

{ #category : #'*Gts-Core' }
GtsV2WireFindings >> labellingSubject [
	"The findings whose retained frames the labelling replays: the replay in which each opened sealed frame stands as its inner frame when the read opened one (P8 6.7), else this read."
	^ (sealedReader ifNotNil: [ :reader | reader shadow ]) ifNil: [ self ]
]

{ #category : #'*Gts-Core' }
GtsV2WireFindings >> retainedContentAt: ordinal [
	^ contents at: ordinal + 1
]

{ #category : #'*Gts-Core' }
GtsV2WireFindings >> retainedRecordFrames [
	^ recordFrames
]

{ #category : #'*Gts-Core' }
GtsV2WireFindings >> retainedIdentifierLists [
	^ identifierLists
]

{ #category : #'*Gts-Core' }
GtsV2WireFindings >> retainedValidCommits [
	^ validCommits
]

{ #category : #'*Gts-Core' }
GtsV2WireFindings >> labellingEventsAt: ordinal [
	"The wire events of a segment that claims the canonical form, in item order starting with its header, or nil."
	^ (contents at: ordinal + 1) at: #events ifAbsent: [ nil ]
]
