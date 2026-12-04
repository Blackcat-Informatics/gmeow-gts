// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "errors"

// ErrReferenceEncoderUnavailable is the failure of a read whose inputs state
// HoldsReferenceEncoder in a build that does not run the reference encoder of the
// storage level (P7 section 4.4): libzstd 1.5.7 at level 12 with window log 26 on
// x86-64. A read states the storage level only with that encoder, and no pure Go encoder
// reproduces its bytes; a reader that does not hold it leaves HoldsReferenceEncoder
// false and the storage level is unchecked. Build with CGO_ENABLED=1, the tag zstdref
// and libzstd 1.5.7 (pkg-config libzstd) to hold the encoder. ReadWhole returns this error before reading the file.
var ErrReferenceEncoderUnavailable = errors.New(
	"gts v2: HoldsReferenceEncoder requires the reference encoder of P7 section 4.4 " +
		"(libzstd 1.5.7 on x86-64): build with CGO_ENABLED=1, the tag zstdref and libzstd 1.5.7, " +
		"or leave HoldsReferenceEncoder false")

// ReferenceEncoderHeld reports whether this build runs the reference encoder of the
// storage level (P7 section 4.4), so that ReadInputs.HoldsReferenceEncoder may be true.
func ReferenceEncoderHeld() bool { return referenceEncoderHeld() }

// checkEncoder is the failure of inputs that state an encoder that this build lacks.
func (in ReadInputs) checkEncoder() error {
	if in.HoldsReferenceEncoder && !referenceEncoderHeld() {
		return ErrReferenceEncoderUnavailable
	}
	return nil
}
