// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"context"
	"errors"
)

// FrozenDelivery binds an independently admitted audience and its recipient
// key to the entire original signed carrier. A nil Recipient means no key.
type FrozenDelivery struct {
	Audience  Digest
	Member    FrozenPin
	Recipient *RecipientKey
}

// openDelivery admits exactly one keys frame, a sealed single-blob pack,
// its sealed member index and a final valid commit. Only the inner read
// sees the statement verification keys. A nil member without an error
// withholds the entire observation from an unauthorized audience.
func (v *frozenView) openDelivery(ctx context.Context, data []byte, d *FrozenDelivery, capacity *ReadCapacity, work *wireSignatureBudget) ([]byte, error) {
	if d.Audience != v.req.Scope.Audience {
		return nil, nil
	}
	if capacity.RegistryVersion < 2 {
		return nil, ErrSealingRegistry
	}
	var inputs ReadInputs
	if d.Recipient != nil {
		inputs.Sealing.RecipientKeys = []RecipientKey{*d.Recipient}
	}
	result, b, err := readWhole(ctx, data, *capacity, inputs, work, availableEncoder())
	if err != nil {
		return nil, err
	}
	file := result.File
	if err := frozenReadStop(file.Findings); err != nil {
		return nil, err
	}
	if len(file.Segments) != 1 || len(file.Findings) != 0 || len(b.wire.Segments) != 1 || b.content == nil || file.End != EndAtValidCommit {
		return nil, errors.New("invalid private carrier")
	}
	seg := file.Segments[0]
	if err := frozenReadStop(seg.Findings); err != nil {
		return nil, err
	}
	items := b.wire.Segments[0].Items
	kinds := [...]uint64{keysType, sealedType, sealedType, commitType}
	if len(items) != len(kinds)+1 || len(seg.Frames) != len(kinds) || len(seg.Findings) != 0 || seg.Integrity != IntegrityIntact || b.content.lastCommits[0] != len(kinds) {
		return nil, errors.New("invalid private segment")
	}
	missing := seg.Frames[1].Fold.Reason == OpaqueMissingKey
	for index, r := range seg.Frames {
		if err := frozenReadStop(r.Findings); err != nil {
			return nil, err
		}
		f := items[index+1].Frame
		if f == nil || f.Type != kinds[index] || f.Link != Linked || f.Payload.State != Verified || f.Malformed != "" || f.EffectiveID == nil {
			return nil, errors.New("invalid private frame")
		}
		if missing && f.Type == sealedType {
			if r.Fold.Reason != OpaqueMissingKey {
				return nil, errors.New("partially opened private carrier")
			}
			for _, finding := range r.Findings {
				if finding.Code != FindingSegmentKeyMissing {
					return nil, errors.New("invalid recipient evidence")
				}
			}
		} else if len(r.Findings) != 0 || r.Fold.Tag == FoldTagOpaque {
			return nil, errors.New("unverified private frame")
		}
	}
	if missing {
		return nil, nil
	}
	content := b.content.segments[0]
	if file.LeftOut != 0 || !file.Visible.Complete || content == nil || len(content.blobs) != 1 || content.blobs[0].position != 2 || b.openedSealed(0).members[3] == nil {
		return nil, errors.New("expected a sealed pack and member index")
	}
	pack := content.blobs[0].content.pack
	if len(pack) != 1 || pack[0].kind != memberBlob || pack[0].digest != d.Member.Digest || uint64(len(pack[0].body)) != d.Member.Length {
		return nil, errors.New("private member mismatch")
	}
	if !v.debit("references", &v.report.Spent.References, v.req.Limits.References, 1) ||
		!v.debit("input_bytes", &v.report.Spent.InputBytes, v.req.Limits.InputBytes, d.Member.Length) {
		return nil, v.stop
	}
	pin := v.pin(pack[0].body)
	if v.stop != nil {
		return nil, v.stop
	}
	if pin != d.Member {
		return nil, errors.New("unverified private member")
	}
	capacity.ItemsPerRead -= uint64(len(items))
	capacity.DecodedBytesPerRead -= b.payloads.total
	capacity.LabelledBytesPerRead -= b.content.weight
	capacity.RebuiltBytesPerRead -= b.content.rebuilt
	capacity.FormedBytesPerRead -= b.content.formed
	return pack[0].body, nil
}
