"SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0"

Class {
	#name : #GtsV2StateLibc,
	#superclass : #FFILibrary,
	#category : #'Gts-Core'
}

{ #category : #'accessing platform' }
GtsV2StateLibc >> unixLibraryName [
	^ 'libc.so.6'
]

{ #category : #'accessing platform' }
GtsV2StateLibc >> macLibraryName [
	^ 'libSystem.dylib'
]

{ #category : #'accessing platform' }
GtsV2StateLibc >> win32LibraryName [
	^ 'msvcrt.dll'
]

{ #category : #files }
GtsV2StateLibc >> open: path flags: flags [
	"open(2) without a creation mode, which the flags used here never need."
	^ self ffiCall: #(int open(void * path, int flags))
]

{ #category : #files }
GtsV2StateLibc >> close: descriptor [
	^ self ffiCall: #(int close(int descriptor))
]

{ #category : #files }
GtsV2StateLibc >> read: descriptor into: buffer count: count at: offset [
	^ self ffiCall: #(long pread(int descriptor, void * buffer, size_t count, int64 offset))
]

{ #category : #files }
GtsV2StateLibc >> write: descriptor from: buffer count: count at: offset [
	^ self ffiCall: #(long pwrite(int descriptor, void * buffer, size_t count, int64 offset))
]

{ #category : #files }
GtsV2StateLibc >> sync: descriptor [
	^ self ffiCall: #(int fsync(int descriptor))
]

{ #category : #files }
GtsV2StateLibc >> lock: descriptor operation: operation [
	^ self ffiCall: #(int flock(int descriptor, int operation))
]

{ #category : #files }
GtsV2StateLibc >> seek: descriptor offset: offset whence: whence [
	^ self ffiCall: #(int64 lseek(int descriptor, int64 offset, int whence))
]
