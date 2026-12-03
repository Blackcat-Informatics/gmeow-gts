"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedSodium,
	#superclass : #FFILibrary,
	#category : #'Gts-Core'
}

{ #category : #'accessing platform' }
GtsV2SealedSodium >> unixLibraryName [
	^ 'libsodium.so'
]

{ #category : #'accessing platform' }
GtsV2SealedSodium >> macLibraryName [
	^ 'libsodium.dylib'
]

{ #category : #'accessing platform' }
GtsV2SealedSodium >> win32LibraryName [
	^ 'libsodium.dll'
]

{ #category : #ffi }
GtsV2SealedSodium >> initializeSodium [
	^ self ffiCall: #(int sodium_init ())
]

{ #category : #ffi }
GtsV2SealedSodium >> scalarMultiply: scalar point: point output: output [
	"X25519 of RFC 7748; libsodium clamps the scalar and reports an all-zero result by a nonzero return, the bytes are still written."
	^ self ffiCall: #(int crypto_scalarmult_curve25519 (void * output, void * scalar, void * point))
]

{ #category : #ffi }
GtsV2SealedSodium >> scalarMultiplyBase: scalar output: output [
	^ self ffiCall: #(int crypto_scalarmult_curve25519_base (void * output, void * scalar))
]
