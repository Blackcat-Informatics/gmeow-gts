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
// returns the output length, or zero when the library reports an error.
static size_t referenceCompress(void *dst, size_t capacity, const void *src, size_t n) {
	ZSTD_CCtx *context = ZSTD_createCCtx();
	if (context == NULL) {
		return 0;
	}
	size_t written = 0;
	if (!ZSTD_isError(ZSTD_CCtx_setParameter(context, ZSTD_c_compressionLevel, 12)) &&
	    !ZSTD_isError(ZSTD_CCtx_setParameter(context, ZSTD_c_windowLog, 26))) {
		size_t result = ZSTD_compress2(context, dst, capacity, src, n);
		if (!ZSTD_isError(result)) {
			written = result;
		}
	}
	ZSTD_freeCCtx(context);
	return written;
}
*/
import "C"

import (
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

// referenceCompress is the compressed frame that the reference encoder writes for the
// payload, or nil when the library fails. It is the encoder's output only where
// referenceEncoderHeld is true.
func referenceCompress(payload []byte) []byte {
	if len(payload) == 0 {
		return nil
	}
	out := make([]byte, uint(C.referenceBound(C.size_t(len(payload)))))
	written := C.referenceCompress(unsafe.Pointer(&out[0]), C.size_t(len(out)), //nolint:gosec // the pointers address live Go slices for the call
		unsafe.Pointer(&payload[0]), C.size_t(len(payload)))
	if written == 0 {
		return nil
	}
	return out[:uint(written)]
}
