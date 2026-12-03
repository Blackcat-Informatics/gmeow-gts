Extension { #name : #GtsV2PayloadBudget }

{ #category : #'*Gts-Core' }
GtsV2PayloadBudget >> sealedStoredLimit [
	^ storedLimit
]

{ #category : #'*Gts-Core' }
GtsV2PayloadBudget >> sealedFrameLimit [
	^ frameLimit
]

{ #category : #'*Gts-Core' }
GtsV2PayloadBudget >> sealedFreshCopy [
	"A budget with the same limits and no total decoded length counted yet."
	^ ((GtsV2PayloadBudget withReadLimit: readLimit) storedLimit: storedLimit frameLimit: frameLimit)
		itemLimit: itemLimit;
		rebuiltLimit: rebuiltLimit;
		formedLimit: formedLimit;
		yourself
]
