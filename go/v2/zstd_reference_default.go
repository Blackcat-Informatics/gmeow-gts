// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//go:build !(cgo && zstdref)

package v2

// referenceEncoderHeld reports whether this build runs the reference encoder of the
// storage level (P7 section 4.4). The default build does not: no pure Go encoder
// reproduces libzstd 1.5.7 at level 12 with window log 26 byte for byte. Build with
// CGO_ENABLED=1 and the tag zstdref, with libzstd 1.5.7 installed, to hold it.
func referenceEncoderHeld() bool { return false }

// referenceCompress is never called in a build that does not hold the reference
// encoder.
func referenceCompress([]byte) ([]byte, error) { return nil, ErrReferenceEncoderUnavailable }
