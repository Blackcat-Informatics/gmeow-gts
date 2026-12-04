"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2SealedLibcrypto,
	#superclass : #FFILibrary,
	#category : #'Gts-Core'
}

{ #category : #'accessing platform' }
GtsV2SealedLibcrypto >> unixLibraryName [
	^ 'libcrypto.so.3'
]

{ #category : #'accessing platform' }
GtsV2SealedLibcrypto >> macLibraryName [
	^ 'libcrypto.3.dylib'
]

{ #category : #'accessing platform' }
GtsV2SealedLibcrypto >> win32LibraryName [
	^ 'libcrypto-3-x64.dll'
]

{ #category : #digests }
GtsV2SealedLibcrypto >> digestNamed: name data: data length: length output: output outputLength: outputLength [
	^ self rawDigest: nil named: name properties: nil data: data length: length output: output outputLength: outputLength
]

{ #category : #digests }
GtsV2SealedLibcrypto >> rawDigest: context named: name properties: properties data: data length: length output: output outputLength: outputLength [
	^ self ffiCall: #(int EVP_Q_digest (void * context, void * name, void * properties, void * data, size_t length, void * output, void * outputLength))
]

{ #category : #digests }
GtsV2SealedLibcrypto >> fetchDigest: name [
	^ self rawFetch: nil digest: name properties: nil
]

{ #category : #digests }
GtsV2SealedLibcrypto >> rawFetch: context digest: name properties: properties [
	^ self ffiCall: #(void * EVP_MD_fetch (void * context, void * name, void * properties))
]

{ #category : #digests }
GtsV2SealedLibcrypto >> newDigestContext [
	^ self ffiCall: #(void * EVP_MD_CTX_new ())
]

{ #category : #digests }
GtsV2SealedLibcrypto >> freeDigestContext: context [
	^ self ffiCall: #(void EVP_MD_CTX_free (void * context))
]

{ #category : #digests }
GtsV2SealedLibcrypto >> freeDigest: digest [
	^ self ffiCall: #(void EVP_MD_free (void * digest))
]

{ #category : #digests }
GtsV2SealedLibcrypto >> digestInit: context digest: digest [
	^ self rawDigestInit: context digest: digest engine: nil
]

{ #category : #digests }
GtsV2SealedLibcrypto >> rawDigestInit: context digest: digest engine: engine [
	^ self ffiCall: #(int EVP_DigestInit_ex (void * context, void * digest, void * engine))
]

{ #category : #digests }
GtsV2SealedLibcrypto >> digestUpdate: context data: data length: length [
	^ self ffiCall: #(int EVP_DigestUpdate (void * context, void * data, size_t length))
]

{ #category : #digests }
GtsV2SealedLibcrypto >> digestFinalXof: context output: output length: length [
	^ self ffiCall: #(int EVP_DigestFinalXOF (void * context, void * output, size_t length))
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> newKeyContextNamed: name [
	^ self rawKeyContext: nil named: name properties: nil
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> rawKeyContext: library named: name properties: properties [
	^ self ffiCall: #(void * EVP_PKEY_CTX_new_from_name (void * library, void * name, void * properties))
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> newKeyContextFrom: key [
	^ self rawKeyContext: nil from: key properties: nil
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> rawKeyContext: library from: key properties: properties [
	^ self ffiCall: #(void * EVP_PKEY_CTX_new_from_pkey (void * library, void * key, void * properties))
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> freeKeyContext: context [
	^ self ffiCall: #(void EVP_PKEY_CTX_free (void * context))
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> freeKey: key [
	^ self ffiCall: #(void EVP_PKEY_free (void * key))
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> fromDataInit: context [
	^ self ffiCall: #(int EVP_PKEY_fromdata_init (void * context))
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> fromData: context key: keyOut selection: selection parameters: parameters [
	^ self ffiCall: #(int EVP_PKEY_fromdata (void * context, void * keyOut, int selection, void * parameters))
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> key: key octetParameter: name into: buffer size: size length: lengthOut [
	^ self ffiCall: #(int EVP_PKEY_get_octet_string_param (void * key, void * name, void * buffer, size_t size, void * lengthOut))
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> decapsulateInit: context [
	^ self rawDecapsulateInit: context parameters: nil
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> rawDecapsulateInit: context parameters: parameters [
	^ self ffiCall: #(int EVP_PKEY_decapsulate_init (void * context, void * parameters))
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> decapsulate: context secret: secret secretLength: secretLength wrapped: wrapped wrappedLength: wrappedLength [
	^ self ffiCall: #(int EVP_PKEY_decapsulate (void * context, void * secret, void * secretLength, void * wrapped, size_t wrappedLength))
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> encapsulateInit: context parameters: parameters [
	^ self ffiCall: #(int EVP_PKEY_encapsulate_init (void * context, void * parameters))
]

{ #category : #'key encapsulation' }
GtsV2SealedLibcrypto >> encapsulate: context wrapped: wrapped wrappedLength: wrappedLength secret: secret secretLength: secretLength [
	^ self ffiCall: #(int EVP_PKEY_encapsulate (void * context, void * wrapped, void * wrappedLength, void * secret, void * secretLength))
]

{ #category : #parameters }
GtsV2SealedLibcrypto >> newParameterBuilder [
	^ self ffiCall: #(void * OSSL_PARAM_BLD_new ())
]

{ #category : #parameters }
GtsV2SealedLibcrypto >> builder: builder pushOctets: key data: data length: length [
	^ self ffiCall: #(int OSSL_PARAM_BLD_push_octet_string (void * builder, void * key, void * data, size_t length))
]

{ #category : #parameters }
GtsV2SealedLibcrypto >> builderParameters: builder [
	^ self ffiCall: #(void * OSSL_PARAM_BLD_to_param (void * builder))
]

{ #category : #parameters }
GtsV2SealedLibcrypto >> freeParameterBuilder: builder [
	^ self ffiCall: #(void OSSL_PARAM_BLD_free (void * builder))
]

{ #category : #parameters }
GtsV2SealedLibcrypto >> freeParameters: parameters [
	^ self ffiCall: #(void OSSL_PARAM_free (void * parameters))
]
