// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"context"
	"errors"
)

// InspectionRequest selects an operation in an independently admitted release.
// Set Capacity.RegistryVersion to 3 for the executable grammar.
type InspectionRequest struct {
	Release   Digest
	Operation string
	Capacity  ReadCapacity
	Limits    FrozenLimits
}

// Inspection records the committed descriptor and per-asset availability.
// With an error only meter data is returned.
type Inspection struct {
	Release, Identifier Digest
	Descriptor          OperationDescriptor
	MeterRevision       string
	Limits, Spent       FrozenLimits
	WholeRead           WorkSpent
}

// InspectOperation inventories a single clear release ending in its admitted
// commit. A missing asset is an availability result. Invalid, unsupported or
// over-budget reads return an error. No code is parsed or executed.
func InspectOperation(ctx context.Context, data []byte, req InspectionRequest) (report Inspection, err error) {
	v := newFrozenView(FrozenRequest{Limits: req.Limits})
	work := newWork(ctx, req.Capacity)
	defer func() {
		if v.stop != nil {
			err = v.stop
		}
		if err != nil {
			report = Inspection{}
		}
		report.MeterRevision = "go-inspect-direct-1"
		report.Limits, report.Spent, report.WholeRead = req.Limits, v.report.Spent, work.spent
	}()
	if !v.debit("input_bytes", &v.report.Spent.InputBytes, req.Limits.InputBytes, uint64(len(data))) {
		return report, v.stop
	}
	result, b, err := readWhole(ctx, data, req.Capacity, ReadInputs{}, &work, availableEncoder())
	if err != nil {
		return report, err
	}
	err = report.inventory(v, req, result.File, b)
	return report, err
}

func inspectionFindings(items []Finding) error {
	if err := frozenReadStop(items); err != nil {
		return err
	}
	for _, f := range items {
		if f.Code != FindingMissingDependency || f.Reason != ReasonBlob {
			return errors.New("invalid release finding: " + f.Code.String())
		}
	}
	return nil
}

func (i *Inspection) inventory(v *frozenView, req InspectionRequest, file FileResult, b *resultBuild) error {
	if err := inspectionFindings(file.Findings); err != nil {
		return err
	}
	if len(file.Segments) != 1 || b.content == nil || len(b.wire.Segments) != 1 || req.Capacity.RegistryVersion < 3 {
		return errors.New("unsupported release view")
	}
	seg := file.Segments[0]
	if err := inspectionFindings(seg.Findings); err != nil {
		return err
	}
	last, ok := b.content.lastCommits[0]
	items := b.wire.Segments[0].Items
	if !ok || last < 0 || last != len(items)-1 || len(seg.Frames)+1 != len(items) || seg.Integrity != IntegrityIntact || file.LeftOut != 0 || !file.Visible.Complete || file.End != EndAtValidCommit && file.End != EndAtAuthenticatedCommit {
		return errors.New("invalid release boundary")
	}
	match := -1
	for _, r := range seg.Frames {
		if err := inspectionFindings(r.Findings); err != nil {
			return err
		}
		f := items[r.Position].Frame
		if f == nil || f.EffectiveID == nil || f.Link != Linked || f.Payload.State != Verified || f.Malformed != "" || r.Fold.Tag == FoldTagOpaque {
			return errors.New("invalid release frame")
		}
		payload := f.Payload.Decoded
		switch f.Type {
		case 1, 6:
		case commitType:
			if int(r.Position) == last {
				i.Release = *f.EffectiveID
			}
		case 9:
			pin := v.pin(payload)
			if v.stop != nil {
				return v.stop
			}
			v.releasePins[pin.Digest] = pin
		case executableType:
			if !v.debit("decoded_bytes", &v.report.Spent.DecodedBytes, req.Limits.DecodedBytes, uint64(len(payload))) {
				return v.stop
			}
			d, failure := parseDescriptor(payload, false)
			if failure != nil {
				return errors.New("invalid descriptor")
			}
			if d.Operation == req.Operation {
				if match >= 0 {
					return errors.New("ambiguous operation")
				}
				match = int(r.Position)
				i.Identifier, i.Descriptor = *f.EffectiveID, d
			}
		default:
			return errors.New("unsupported release frame")
		}
	}
	if match < 0 || i.Release != req.Release {
		return errors.New("operation or release mismatch")
	}
	bound := false
	v.releaseBindings(b.content.segments[0], last, func(iri string, id Digest, at int) {
		if iri == req.Operation {
			if id != i.Identifier || at <= match {
				v.block("invalid")
			}
			bound = true
		}
	})
	if v.stop != nil {
		return v.stop
	}
	if !bound || v.complete != "verified" {
		return errors.New("invalid release binding")
	}
	d := &i.Descriptor
	for _, a := range []*OperationAsset{&d.Code, &d.Definition, &d.Schema, &d.Layout} {
		if !v.debit("references", &v.report.Spent.References, req.Limits.References, 1) {
			return v.stop
		}
		pin, found := v.releasePins[a.Pin.Digest]
		if found && pin != a.Pin {
			return errors.New("pin length mismatch")
		}
		a.Available = found && v.names[a.Pin.Digest]
		if a.IRI != "" {
			name, exists := v.bindings[a.IRI]
			if exists && name != a.Pin.Digest {
				return errors.New("asset binding mismatch")
			}
			a.Available = a.Available && exists
		}
	}
	return nil
}
