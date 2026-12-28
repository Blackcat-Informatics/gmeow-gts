"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateHandoffFile,
	#superclass : #Object,
	#instVars : [ 'storage', 'admission' ],
	#category : #'Gts-Core'
}

{ #category : #'instance creation' }
GtsV2StateHandoffFile class >> storage: storage admission: admission [
	"One working file, a GtsV2StateStorage, and the facts that its caller admitted about it, a GtsV2StateFileAdmission."
	^ self new setStorage: storage admission: admission
]

{ #category : #initialization }
GtsV2StateHandoffFile >> setStorage: aStorage admission: anAdmission [
	storage := aStorage.
	admission := anAdmission
]

{ #category : #accessing }
GtsV2StateHandoffFile >> storage [
	^ storage
]

{ #category : #accessing }
GtsV2StateHandoffFile >> admission [
	^ admission
]
