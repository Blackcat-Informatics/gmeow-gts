// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//go:build cgo && zstdref

package v2

/*
#cgo pkg-config: libzstd
#include <zstd.h>

// referenceVersion is the version number of the linked libzstd.
static unsigned referenceVersion(void) { return ZSTD_versionNumber(); }

// referenceBound is the largest output of a compression of n octets.
static size_t referenceBound(size_t n) { return ZSTD_compressBound(n); }

// referenceCompress compresses src into dst as one frame with the two parameters of the
// reference encoder (P7 section 4.4): compression level 12 and window log 26. It
// returns a libzstd error description on failure.
static const char *referenceCompress(void *dst, size_t capacity, const void *src, size_t n, size_t *written) {
	ZSTD_CCtx *context = ZSTD_createCCtx();
	if (context == NULL) {
		return "cannot allocate a compression context";
	}
	size_t status = ZSTD_CCtx_setParameter(context, ZSTD_c_compressionLevel, 12);
	if (!ZSTD_isError(status)) {
		status = ZSTD_CCtx_setParameter(context, ZSTD_c_windowLog, 26);
	}
	if (!ZSTD_isError(status)) {
		status = ZSTD_compress2(context, dst, capacity, src, n);
	}
	ZSTD_freeCCtx(context);
	if (ZSTD_isError(status)) {
		return ZSTD_getErrorName(status);
	}
	*written = status;
	return NULL;
}
*/
import "C"

import (
	"fmt"
	"math"
	"runtime"
	"unsafe"
)

// referenceLibraryVersion is the version number of libzstd 1.5.7, the library of the
// reference encoder.
const referenceLibraryVersion = 10507

// referenceEncoderHeld reports whether this build runs the reference encoder of the
// storage level (P7 section 4.4): libzstd 1.5.7 linked into a build for x86-64.
func referenceEncoderHeld() bool {
	return runtime.GOARCH == "amd64" && uint(C.referenceVersion()) == referenceLibraryVersion
}

// referenceCompress returns the compressed frame produced by the reference library.
func referenceCompress(payload []byte) ([]byte, error) {
	bound := uint64(C.referenceBound(C.size_t(len(payload))))
	if bound == 0 || bound > math.MaxInt {
		return nil, fmt.Errorf("libzstd reference encoder: invalid compression bound for %d bytes", len(payload))
	}
	return referenceCompressInto(payload, make([]byte, int(bound)))
}

func referenceCompressInto(payload, dst []byte) ([]byte, error) {
	var written C.size_t
	failure := C.referenceCompress(unsafe.Pointer(unsafe.SliceData(dst)), C.size_t(len(dst)),
		unsafe.Pointer(unsafe.SliceData(payload)), C.size_t(len(payload)), &written)
	if failure != nil {
		return nil, fmt.Errorf("libzstd reference encoder: %s", C.GoString(failure))
	}
	return dst[:int(written)], nil
}
