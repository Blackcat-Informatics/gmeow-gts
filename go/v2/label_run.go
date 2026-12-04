// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"errors"
	"fmt"

	"go.blackcatinformatics.ca/gts/v2/labelling"
)

// labelMeter adapts the work budget of a read to the Meter of L1: each debit is made
// at the stage of the run, against the labelling credit, and the successful debits are
// kept so that the run can be debited again in the canonical check.
type labelMeter struct {
	work     *wireSignatureBudget
	stage    uint64
	recorded *labelling.Recorder
}

// Debit debits units at the stage of the meter. The error that it returns is the
// *ReadStopped of the failed debit or of the signal that was observed.
func (m *labelMeter) Debit(item string, units uint64) error {
	if stop := m.work.debitLabelling(m.stage, units, true); stop != nil {
		return stop
	}
	if m.recorded != nil {
		return m.recorded.Debit(item, units)
	}
	return nil
}

// labelRun is the outcome of the L1 run of a fold: the labelling, its debits and what
// the read takes from it.
type labelRun struct {
	result *labelling.Result
	// entries are all debits of the run, in the order they were made.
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
	// each eligible check replays the own fold ledger in segment order.
	canonical map[int]*canonicalOutcome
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
func (b *resultBuild) labelFold(fold *contentFold, stage uint64, limits *Limits) (*labelRun, FindingReason, error) {
	meter := &labelMeter{work: b.work, stage: stage, recorded: &labelling.Recorder{}}
	limit := uint64(labelling.MaxUnits)
	if limits != nil {
		if fold.size > limits.LabelledLines {
			return nil, ReasonRefusalSize, nil
		}
		limit = limits.LabellingUnits
	}
	result, err := labelling.LabelWithLimit(fold.labelled.Input, meter, limit)
	if err != nil {
		var limitRefusal *labelling.LimitRefused
		var overflow *labelling.OverflowError
		var refused *labelling.Refused
		switch {
		case stopOf(err) != nil:
			return nil, 0, err
		case errors.As(err, &limitRefusal):
			return nil, ReasonRefusalLimit, nil
		case errors.As(err, &overflow):
			// A charge above 2^64-1 is a failed debit that no credit covers.
			return nil, 0, b.work.debitLabelling(stage, 0, false)
		case errors.As(err, &refused) && refused.Kind == "width":
			return nil, ReasonRefusalWidth, nil
		}
		return nil, 0, fmt.Errorf("gts v2: label fold: %w", err)
	}
	run := &labelRun{result: result, entries: meter.recorded.Entries(), blanks: make(map[int]uint64, len(fold.labelled.BlankSources))}
	if !fold.labelled.Held {
		digest := Digest(result.Sequence.Digest)
		run.digest = &digest
	}
	for ref, source := range fold.labelled.BlankSources {
		node, found := result.Node(source)
		if !found {
			return nil, 0, fmt.Errorf("gts v2: term %d has no blank node label in its fold", ref)
		}
		run.blanks[ref] = node.Position
	}
	return run, 0, nil
}

// refuseLabelling records that the labelling of fold, run at segment (-1 for the
// file), was refused by L1 with reason.
func (b *resultBuild) refuseLabelling(fold *contentFold, segment int, reason FindingReason) {
	fold.labelled, fold.refusal = nil, reason
	b.content.findings = append(b.content.findings, contentFinding{segment, Finding{
		Code: FindingLabellingRefused, Reason: reason,
	}})
	b.content.byPlace = nil
}

// labelContent runs one own or file fold against the invocation credit and
// records both kinds of ordinary L1 refusal in the fold's finding list.
func (b *resultBuild) labelContent(fold *contentFold, segment int, stage uint64) (*labelRun, error) {
	if fold == nil || fold.labelled == nil {
		return nil, nil
	}
	var limits *Limits
	if b.marks != nil && (segment < 0 || b.marks.segments[segment]) {
		limits = b.marks.limits
	}
	run, reason, err := b.labelFold(fold, stage, limits)
	if reason != 0 {
		b.refuseLabelling(fold, segment, reason)
	}
	return run, err
}

// finishWhole completes each segment's content phase (R11–R15), the file
// fold (R16–R18), then each segment's closing phase (R19–R23).
func (b *resultBuild) finishWhole() error {
	if !b.work.boundary() {
		return b.work.stopped
	}
	b.labels = &labelState{own: make(map[int]*labelRun), canonical: make(map[int]*canonicalOutcome)}
	b.marks = b.honouredMarks()
	if err := b.readContent(); err != nil {
		return err
	}
	content := b.content
	b.describe(content.findings)
	if !b.work.boundary() {
		return b.work.stopped
	}
	var err error
	b.labels.file, err = b.labelContent(content.file, -1, StageFoldLabelling)
	if err != nil {
		return err
	}
	for ordinal := range b.wire.Segments {
		s := &b.wire.Segments[ordinal]
		own := content.own[ordinal]
		if !b.work.boundary() {
			return b.work.stopped
		}
		if own != nil {
			b.checkClosingIndex(ordinal, own, b.labels.own[ordinal])
		}
		if !s.verifySignatures(b.keys.held, b.work) || !b.work.boundary() {
			return b.work.stopped
		}
		if reason := b.suppressedFold(); reason != 0 && canonicalClaimed(*s) {
			b.labels.canonical[ordinal] = uncheckedCanonical(reason)
		}
		if own == nil {
			continue
		}
		outcome, err := b.canonicalOf(ordinal, own, b.labels.own[ordinal])
		if err != nil {
			return err
		}
		if b.work.stopped != nil {
			return b.work.stopped
		}
		if outcome == nil {
			continue
		}
		b.labels.canonical[ordinal] = outcome
		if difference := outcome.result.FirstDifference; difference != nil {
			content.findings = append(content.findings, contentFinding{ordinal, Finding{
				Code: FindingCanonicalViolated, Reason: canonicalReason(difference.Check),
				Position: uintPointer(difference.ItemPosition),
			}})
			content.byPlace = nil
		}
	}
	if !b.work.boundary() {
		return b.work.stopped
	}
	return nil
}
