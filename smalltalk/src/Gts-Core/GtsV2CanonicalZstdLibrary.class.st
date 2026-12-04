"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2CanonicalZstdLibrary,
	#superclass : #GtsZstdLibrary,
	#category : #'Gts-Core'
}

{ #category : #ffi }
GtsV2CanonicalZstdLibrary >> createContext [
	^ self ffiCall: #(void * ZSTD_createCCtx #())
]

{ #category : #ffi }
GtsV2CanonicalZstdLibrary >> freeContext: context [
	^ self ffiCall: #(size_t ZSTD_freeCCtx #(void * context))
]

{ #category : #ffi }
GtsV2CanonicalZstdLibrary >> setParameter: parameter value: value on: context [
	^ self ffiCall: #(size_t ZSTD_CCtx_setParameter #(void * context, int parameter, int value))
]

{ #category : #ffi }
GtsV2CanonicalZstdLibrary >> compress2: context into: outputBytes capacity: outputCapacity from: inputBytes length: inputLength [
	^ self ffiCall: #(size_t ZSTD_compress2 #(void * context, void * outputBytes, size_t outputCapacity, const void * inputBytes, size_t inputLength))
]
