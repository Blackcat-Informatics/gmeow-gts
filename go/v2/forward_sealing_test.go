// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
)

func TestForwardHeldSealingAndSignatureDebits(t *testing.T) {
	var spec struct{ Cases []budgetVectorCase }
	if err := json.Unmarshal(budgetFile(t, "read__budget__sealed-example.json"), &spec); err != nil {
		t.Fatal(err)
	}
	c := spec.Cases[0]
	in := c.inputs(t)
	data := budgetFile(t, c.InputFile)
	frames := storedFrames(t, data)
	// The empty item holds the declaration and the sealed frame until the resync horizon.
	prefix := slices.Concat(data[:11], []byte{0x80}, data[11:frames[1].end])
	for _, tc := range []struct{ credit, spent, stage uint64 }{{681, 644, 1}, {703, 682, 2}, {704, 704, 0}} {
		for _, step := range []int{1, 65536} {
			t.Run(fmt.Sprintf("receipt-%d-%d", tc.credit, step), func(t *testing.T) {
				cap := DefaultReadCapacity()
				cap.RegistryVersion = 2
				cap.Access = AccessForward
				cap.CryptographicUnits = tc.credit
				r, h, err := NewForwardReader(t.Context(), cap, in)
				if err != nil {
					t.Fatal(err)
				}
				feed := func(w []byte) error {
					for len(w) > 0 {
						n, e := r.Feed(w[:min(len(w), step)], h)
						w = w[n:]
						if e != nil {
							return e
						}
					}
					return nil
				}
				err = feed(prefix)
				if tc.stage != 0 {
					var stop *ReadStopped
					if !errors.As(err, &stop) || stop.Stage != tc.stage || r.Spent().Cryptographic != tc.spent || h.Latest().At != 1386 {
						t.Fatalf("stop %v spent %+v prior %d", err, r.Spent(), h.Latest().At)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, end := range []bool{false, true, false} {
					p, e := r.Point(end, h)
					if e != nil {
						t.Fatal(e)
					}
					if s := p.Result.File.Segments[0]; len(s.Frames) != 2 || s.Frames[1].Fold.Tag != FoldTagFolded || len(p.Listing) != 0 || r.Spent().Cryptographic != tc.spent {
						t.Fatalf("frames %+v listing %d spent %+v", s.Frames, len(p.Listing), r.Spent())
					}
				}
				// A second header and malformed item start a new recovery run as
				// the first one replays. The reader never reaches an idle boundary
				// between them. Only the old window could reuse the plaintext.
				crypto := r.segment.decisions.content.crypto
				if cache := crypto.sealingReceipts; cache == nil || len(cache.openings) != 1 {
					t.Fatal("missing receipt for replayable sealed frame")
				}
				next := slices.Concat(data[:11], []byte{0x80}, encBytes(bytes.Repeat([]byte{0}, resyncMax)))
				if err := feed(next[:12+resyncMax-len(prefix)]); err != nil {
					t.Fatal(err)
				}
				if r.run == nil || r.run.failed.start <= uint64(len(prefix)) {
					t.Fatal("second recovery window did not replace the first")
				}
				if cache := crypto.sealingReceipts; cache != nil && (len(cache.openings) != 0 || len(cache.resolutions) != 0) {
					t.Fatal("new recovery window retained the old segment's opening or resolution")
				}
				if len(h.Latest().Listing) == 0 || r.Spent().Cryptographic != tc.spent {
					t.Fatalf("after replay listing %d spent %+v", len(h.Latest().Listing), r.Spent())
				}
			})
		}
	}
	// A replacement identifier leaves F broken until G heals it. Both carry a signature.
	signed := frames[2].signatures
	f := slices.Concat(data[:frames[0].end-1], signed)
	f[frames[0].end-2] ^= 1
	g := slices.Concat(data[frames[0].end:frames[1].end-1], signed)
	for _, tc := range []struct{ credit, spent, stage uint64 }{{730, 712, 1}, {751, 750, 2}, {839, 772, 5}, {907, 840, 5}, {908, 908, 0}} {
		for _, step := range []int{1, 65536} {
			t.Run(fmt.Sprintf("healing-%d-%d", tc.credit, step), func(t *testing.T) {
				cap := DefaultReadCapacity()
				cap.RegistryVersion = 2
				cap.Access = AccessForward
				cap.CryptographicUnits = tc.credit
				r, h, err := NewForwardReader(t.Context(), cap, in)
				if err != nil {
					t.Fatal(err)
				}
				data := slices.Concat(f, g)
				for len(data) > 0 && err == nil {
					var n int
					n, err = r.Feed(data[:min(len(data), step)], h)
					data = data[n:]
				}
				if tc.stage != 0 {
					var stop *ReadStopped
					if !errors.As(err, &stop) || stop.Stage != tc.stage || h.Latest().At != uint64(len(f)) || len(h.Latest().Listing) != 0 {
						t.Fatalf("err %v last %d, want %d", err, h.Latest().At, len(f))
					}
				} else if err != nil || len(h.Latest().Listing) == 0 {
					t.Fatalf("err %v listing %d", err, len(h.Latest().Listing))
				}
				if r.Spent().Cryptographic != tc.spent {
					t.Fatalf("spent %+v", r.Spent())
				}
			})
		}
	}
}

func TestForwardCapabilityAndAdmissionBoundaries(t *testing.T) {
	capacity := DefaultReadCapacity()
	capacity.Access, capacity.RegistryVersion = AccessForward, 4
	if _, _, err := NewForwardReader(t.Context(), capacity, ReadInputs{}); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("registry 4 admission: %v", err)
	}
	capacity.RegistryVersion = 2
	if _, _, err := NewForwardReader(t.Context(), capacity, ReadInputs{Profiles: []ProfileChecks{{Profile: ProfileStream, Checks: streamChecks + 1}}}); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("stream-profile claim beyond its checks admission: %v", err)
	}
	if _, _, err := NewForwardReader(t.Context(), capacity, ReadInputs{Profiles: []ProfileChecks{{Profile: ProfileStream, Checks: streamChecks}}}); err != nil {
		t.Fatalf("stream-profile admission: %v", err)
	}
	r, h, err := NewForwardReader(t.Context(), capacity, ReadInputs{})
	if err != nil {
		t.Fatal(err)
	}
	// A parity frame is judged at its arrival (P7-59), and the end of the stream gives the
	// parity findings of the whole read (P7 section 3.7, FIELDS BY ACCESS).
	data := budgetFile(t, "stream-not-run.bin")
	n, err := r.Feed(data, h)
	if err != nil || n != len(data) {
		t.Fatalf("parity: consumed %d of %d, error %v", n, len(data), err)
	}
	point, err := r.Point(true, h)
	if err != nil {
		t.Fatal(err)
	}
	whole := capacity
	whole.Access = AccessWhole
	expected, _, err := ReadWhole(t.Context(), data, whole, ReadInputs{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := parityFindings(point.Result), parityFindings(expected); !slices.Equal(got, want) || len(want) == 0 {
		t.Fatalf("parity findings %v, want %v", got, want)
	}
	capacity.CryptographicUnits = 6
	r, h, err = NewForwardReader(t.Context(), capacity, ReadInputs{TrustedKeys: []Digest{{}, {1}}})
	var stop *ReadStopped
	if !errors.As(err, &stop) || h != nil || r == nil || r.Spent().Cryptographic != 6 {
		t.Fatalf("key admission: reader present %v, history present %v, stop %v", r != nil, h != nil, err)
	}
}

// parityFindings lists the parity and unprotected-tail findings of every segment and frame
// that forward access runs.
func parityFindings(result ReadResult) []string {
	var out []string
	for _, s := range result.File.Segments {
		notes := slices.Clone(s.Findings)
		for _, f := range s.Frames {
			notes = append(notes, f.Findings...)
		}
		for _, f := range notes {
			// R9 REPAIR is not run under forward access (P7 section 3.7), so its findings are not compared.
			if f.Code >= FindingParityDamaged && f.Code <= FindingUnprotectedTail && f.Code != FindingRepaired && f.Code != FindingRepairFailed {
				out = append(out, fmt.Sprintf("%d/%v/%v/%v/%v", f.Code, f.Reason, deref(f.Position), deref(f.Offset), deref(f.Count)))
			}
		}
	}
	return out
}

func deref(v *uint64) any {
	if v == nil {
		return nil
	}
	return *v
}
