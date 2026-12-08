// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"errors"
	"fmt"

	"go.blackcatinformatics.ca/gts/v2/labelling"
)

// This file ports the L1 runs of python/src/gts/v2/content.py (`_own_labelling`,
// `_label_fold`, the closing phase of `_read_content_raising`) and of
// fold_labelling.py (`FoldLabellingBudget.label_fold`, `flush_canonical`): the run of
// L1 on the labelled set of each own fold (stage tag 3, P7 R15), of the fold of the
// file (tag 4, R18), and the debit again of the runs of the canonical check (tag 6,
// R22), each against the labelling credit of the work budget that the wire read left
// (P7 section 2.2).

// labelMeter adapts the work budget of a read to the Meter of L1: each debit is made
// at the stage of the run, against the labelling credit, and the non-zero debits are
// kept so that the run can be debited again in the canonical check.
type labelMeter struct {
	work     *workBudget
	stage    Stage
	recorded labelling.Recorder
}

// Debit debits units at the stage of the meter. The error that it returns is the
// *ReadStopped of the failed debit or of the signal that was observed.
func (m *labelMeter) Debit(item string, units uint64) error {
	if stop := m.work.debit(LabellingCredit, m.stage, units, true); stop != nil {
		return stop
	}
	return m.recorded.Debit(item, units)
}

// labelRun is the outcome of the L1 run of a fold: the labelling, its debits and what
// the read takes from it.
type labelRun struct {
	result *labelling.Result
	// entries are the non-zero debits of the run, in the order they were made.
	entries []labelling.Entry
	// digest is the content digest of the fold: absent when a row, a binding or an
	// entry of the fold was held (P3 section 6.1).
	digest *Digest
	// blanks is the final position of each blank node of the fold, by pool term.
	blanks map[int]uint64
}

// labelState is what the labelling phase of a read produced.
type labelState struct {
	// own and file are the runs of the own folds, by ordinal, and of the fold of the
	// file.
	own  map[int]*labelRun
	file *labelRun
	// canonical is the canonical_result of each segment whose own fold was read;
	// deferred are the runs that the canonical check debits again, in segment order.
	canonical map[int]*canonicalOutcome
	deferred  []*labelRun
	// visibility is the visibility of the fold of the file, set when the read made an
	// own fold of its segments (P7 section 1.3).
	visible *Visibility
}

// stopOf is the *ReadStopped that an error of a labelling run carries, when it is one.
func stopOf(err error) *ReadStopped {
	var stop *ReadStopped
	if errors.As(err, &stop) {
		return stop
	}
	return nil
}

// labelFold runs L1 on the labelled set of fold, debiting the labelling credit at
// stage. It returns the run, or the reason that the labelling of the fold is refused
// (refusal_width), or the stop that ended the read.
func (b *resultBuild) labelFold(fold *contentFold, stage Stage) (*labelRun, FindingReason, *ReadStopped) {
	meter := &labelMeter{work: b.work, stage: stage}
	result, err := labelling.Label(fold.labelled.Input, meter)
	if err != nil {
		var overflow *labelling.OverflowError
		var refused *labelling.Refused
		switch {
		case stopOf(err) != nil:
			return nil, 0, stopOf(err)
		case errors.As(err, &overflow):
			// A charge above 2^64-1 is a failed debit that no credit covers.
			return nil, 0, b.work.debit(LabellingCredit, stage, 0, false)
		case errors.As(err, &refused) && refused.Kind == "width":
			return nil, ReasonRefusalWidth, nil
		}
		panic(fmt.Sprintf("v2: the labelling of a fold failed unexpectedly: %v", err))
	}
	run := &labelRun{result: result, entries: meter.recorded.Entries(), blanks: make(map[int]uint64, len(fold.labelled.BlankSources))}
	if !fold.labelled.Held {
		digest := Digest(result.Sequence.Digest)
		run.digest = &digest
	}
	for ref, source := range fold.labelled.BlankSources {
		node, found := result.Node(source)
		if !found {
			panic(fmt.Sprintf("v2: the blank node of term %d has no label in the labelling of its fold", ref))
		}
		run.blanks[ref] = node.Position
	}
	return run, 0, nil
}

// refuseLabelling records that the labelling of fold, run at segment (-1 for the
// file), was refused by L1 with reason.
func (b *resultBuild) refuseLabelling(fold *contentFold, segment int, reason FindingReason) {
	fold.labelled, fold.refusal = nil, reason
	b.content().findings = append(b.content().findings, contentFinding{segment, Finding{
		Code: FindingLabellingRefused, Reason: reason,
	}})
	b.content().byPlace = nil
}

// runLabelling makes the L1 runs of the read in the order of python/src/gts/v2/content.py
// and observes the caller's signal at the stage boundaries that it states: before the
// own-fold labelling of each segment, before the labelling of the fold of the file,
// before and after the canonical checks are debited, and before the result is
// returned. It returns the stop that ended the read, or nil.
func (b *resultBuild) runLabelling() *ReadStopped {
	content := b.content()
	state := &labelState{own: make(map[int]*labelRun), canonical: make(map[int]*canonicalOutcome)}
	b.labels = state
	itemLimit := b.wire.Stop == ItemLimit
	marks := b.honouredMarks()
	for ordinal, s := range b.wire.Segments {
		if s.headerOutcome() != openerReadable {
			continue
		}
		if itemLimit {
			if canonicalClaimed(s) {
				state.canonical[ordinal] = itemLimitCanonical()
			}
			continue
		}
		if stop := b.work.boundary(); stop != nil {
			return stop
		}
		fold := content.own[ordinal]
		if fold == nil {
			continue
		}
		var run *labelRun
		if fold.labelled != nil {
			var reason FindingReason
			var stop *ReadStopped
			if marks != nil && marks.segments[ordinal] {
				reason = marks.refusedByLimits(fold)
			}
			if reason == 0 {
				run, reason, stop = b.labelFold(fold, StageOwnFoldLabelling)
			}
			if stop != nil {
				return stop
			}
			if reason != 0 {
				b.refuseLabelling(fold, ordinal, reason)
			}
		}
		state.own[ordinal] = run
		b.checkClosingIndex(ordinal, fold, run)
		if outcome := b.canonicalOf(ordinal, fold, run); outcome != nil {
			state.canonical[ordinal] = outcome
			if run != nil && outcome.result.Labelling.Tag != CheckTagUnchecked {
				state.deferred = append(state.deferred, run)
			}
			if difference := outcome.result.FirstDifference; difference != nil {
				content.findings = append(content.findings, contentFinding{ordinal, Finding{
					Code: FindingCanonicalViolated, Reason: canonicalReason(difference.Check),
					Position: uintPointer(difference.ItemPosition),
				}})
				content.byPlace = nil
			}
		}
	}
	if len(b.wire.Segments) != 0 && !itemLimit && content.file != nil {
		if stop := b.work.boundary(); stop != nil {
			return stop
		}
		if fold := content.file; fold.labelled != nil {
			var run *labelRun
			var reason FindingReason
			var stop *ReadStopped
			if marks != nil {
				reason = marks.refusedByLimits(fold)
			}
			if reason == 0 {
				run, reason, stop = b.labelFold(fold, StageFoldLabelling)
			}
			if stop != nil {
				return stop
			}
			if reason != 0 {
				b.refuseLabelling(fold, -1, reason)
			}
			state.file = run
		}
	}
	if stop := b.work.boundary(); stop != nil {
		return stop
	}
	for _, run := range state.deferred {
		if err := labelling.Replay(&labelMeter{work: b.work, stage: StageCanonicalCheck}, run.entries); err != nil {
			return stopOf(err)
		}
	}
	return b.work.boundary()
}

// budget is the work budget that BuildReadResult goes on debiting: the one the wire
// read used. A wire result that no read made (one built by hand) gets the budget of
// its capacity less what it states it spent.
func (r WireResult) budget(capacity ReadCapacity, inputs ReadInputs) *workBudget {
	if r.work != nil {
		return r.work
	}
	work := newWorkBudget(capacity, inputs.Cancelled)
	work.remaining[LabellingCredit] -= min(r.Spent.Labelling, work.remaining[LabellingCredit])
	work.remaining[CryptographicCredit] -= min(r.Spent.Cryptographic, work.remaining[CryptographicCredit])
	return work
}
