// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"context"
	"slices"
)

// forwardCrypto owns one admission of the caller's keys and one pair of credits
// over all segments and chunks. Each decided frame passes through R11 and R20
// before its result can be handed over.
type forwardCrypto struct {
	receipts        map[forwardSignatureSubject][]SignatureResult
	receiptFloor    int
	sealingReceipts *forwardSealingReceipts
	projection      *forwardJournal
	// retained is true for a view that outlives a boundary. It resolves keys in
	// its own entries: the live table still has to see them unresolved.
	retained bool
	work     *wireSignatureBudget
	keys     admittedInputs
	payloads payloadBudget
	failed   map[[32]byte]int
	opener   Opener
	table    *segmentKeyTable
}

func newForwardCrypto(ctx context.Context, capacity ReadCapacity, inputs ReadInputs) (*forwardCrypto, error) {
	capacity.Access = AccessForward
	work := newWork(ctx, capacity)
	r := &forwardCrypto{work: &work, payloads: payloadBudget{capacity: capacity, marks: inputs.Marks}, failed: make(map[[32]byte]int)}
	var err error
	r.keys, err = r.work.admitInputs(capacity, inputs)
	if err != nil {
		return r, err
	}
	for id, key := range r.keys.held {
		key.public = slices.Clone(key.public)
		r.keys.held[id] = key
	}
	if inputs.Marks != nil {
		limits := *inputs.Marks
		r.payloads.marks = &limits
	}
	return r, nil
}

func (r *forwardCrypto) segment(opener Opener) {
	r.opener = opener
	r.table = nil
	if opener.ID != nil && min(opener.Registry, r.payloads.capacity.RegistryVersion) >= 2 {
		r.table = newSegmentKeyTable(opener.Registry > r.payloads.capacity.RegistryVersion)
	}
}

// observe records only the wire use of a key index. The first non-transparent
// item after a keys frame is observed before the pending frame is judged.
func (r *forwardCrypto) observe(item Item, position int) {
	if r.table != nil {
		r.table.observeUse(item, position)
	}
}

// open runs the P8 part of R11 at the decided frame. next is the position of
// the non-transparent witness of a pending keys frame, or the segment length.
func (r *forwardCrypto) open(item Item, declaration *keyDeclaration, position, next int, ordinal uint64, stopped bool, report func(int, KeyResolution)) (sealedFrameOutcome, error) {
	if !r.work.boundary() {
		return sealedFrameOutcome{}, r.work.stopped
	}
	if stopped || r.table == nil {
		return sealedFrameOutcome{}, nil
	}
	frame := item.Frame
	switch frame.Type {
	case keysType:
		if reason := r.table.install(frame, next, declaration); reason != "" {
			return sealedFrameOutcome{finding: Finding{Code: FindingMalformedValue, Reason: reasonCode(reason)}}, nil
		}
	case sealedType:
		var replay *forwardSealingAttempt
		if r.sealingReceipts != nil {
			replay = &forwardSealingAttempt{r.sealingReceipts, item.Offset, r.projection != nil}
		}
		index, ok := sealedKeyIndex(item)
		if r.projection != nil && ok && index < uint64(len(r.table.entries)) {
			if r.retained && !r.table.private && !r.table.entries[index].resolved {
				r.table.entries, r.table.private = slices.Clone(r.table.entries), true
			}
			entry := &r.table.entries[index]
			if !entry.resolved && !r.table.private {
				prior := *entry
				r.projection.save(func() { *entry = prior })
			}
		}
		out := r.opener.openFrame(frame, position, ordinal, r.table, r.keys.sealing, &r.payloads, r.failed, r.work, replay, report)
		if r.work.stopped != nil {
			return sealedFrameOutcome{}, r.work.stopped
		}
		if r.projection != nil && out.finding.Code == FindingSealFailed {
			key := r.table.entries[index].key
			r.projection.save(func() {
				if r.failed[key] == 1 {
					delete(r.failed, key)
				} else {
					r.failed[key]--
				}
			})
		}
		return out, nil
	}
	return sealedFrameOutcome{}, nil
}

// Physical frame bounds identify the immutable list of records, including its
// order, algorithms, keys and values. Its ordinal in that list identifies each
// record even when a later frame repeats the same bytes.
type forwardSignatureSubject struct {
	start, end int
	opener, id Digest
}

// verify retains the result of each pending record for every subject on which
// the prefix has included it. A replay can change either signed identifier.
func (r *forwardCrypto) verify(item Item, opener *Digest) error {
	if !r.work.boundary() {
		return r.work.stopped
	}
	frame := item.Frame
	if !frame.signed || len(frame.records) == 0 {
		return nil
	}
	key := forwardSignatureSubject{item.Offset, item.End, *opener, *frame.EffectiveID}
	if results, ok := r.receipts[key]; ok {
		frame.Signatures = results
	} else {
		if !frame.verifySignatures(opener, r.keys.held, r.work) {
			return r.work.stopped
		}
		if r.projection != nil {
			if r.receipts == nil {
				r.receipts = make(map[forwardSignatureSubject][]SignatureResult)
			}
			r.receipts[key] = frame.Signatures
		}
	}
	frame.records = nil
	return nil
}

// forgetBefore drops checks for frames that can no longer be replayed. The
// floor is constant while a run holds additional bytes.
func (r *forwardCrypto) forgetBefore(offset int) {
	if offset <= r.receiptFloor {
		return
	}
	for subject := range r.receipts {
		if subject.start < offset {
			delete(r.receipts, subject)
		}
	}
	if sealing := r.sealingReceipts; sealing != nil {
		sealing.forgetBefore(offset, r.opener.ID, r.table)
		if len(sealing.openings) == 0 && len(sealing.resolutions) == 0 {
			r.sealingReceipts = nil
		}
	}
	r.receiptFloor = offset
}
