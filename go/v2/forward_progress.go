// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// coverageCount counts ordinary non-index frames and folded suppression
// frames. These two totals have the same P6 authentication rule.
type coverageCount struct{ frames, suppress uint64 }

func (c coverageCount) plus(other coverageCount) coverageCount {
	return coverageCount{c.frames + other.frames, c.suppress + other.suppress}
}

type forwardProgress struct {
	head                                  Digest
	commits                               commitProgress
	anchored                              uint64
	anchorBroken                          bool
	ordinary, runFirst, nonIndex          uint64
	eligible, authenticated, missingInRun coverageCount
	end                                   FileEnd
}

func newForwardProgress(opener Digest) forwardProgress {
	return forwardProgress{head: opener, commits: newCommitProgress(opener), end: EndNoCommit}
}

// observe folds this final wire position into the range and coverage counts.
// A trusted valid commit covers all linked frames through itself, while a
// trusted ordinary signature covers only the current unbroken run.
func (p *forwardProgress) observe(item Item, position int, suppress bool, trusted map[Digest]bool) (CommitMismatch, []SignatureOutcome) {
	mismatch, valid := p.commits.observe(position, item)
	f := item.Frame
	if f == nil {
		if p.commits.committed != 0 && (item.Kind == OpaqueItem || item.Kind == DamagedRegion || item.Kind == UncheckedItem) {
			p.end = EndAfterCommit
		}
		return mismatch, nil
	}
	if f.Transparent {
		return mismatch, nil
	}
	if p.commits.committed != 0 && f.Type != indexType {
		p.end = EndAfterCommit
	}
	if f.EffectiveID == nil {
		p.runFirst = p.ordinary
		p.missingInRun = coverageCount{}
		return mismatch, nil
	}
	coverage, authorized := frameCoverage(f, p.runFirst, p.ordinary, valid, trusted)
	p.ordinary++
	if f.Type != indexType {
		p.nonIndex++
	}
	if f.Link == Broken {
		p.anchorBroken = true
		p.runFirst = p.ordinary
		p.missingInRun = coverageCount{}
		return mismatch, signatureOutcomes(f.Signatures, coverage)
	}
	if !p.anchorBroken {
		p.anchored++
	}
	itemCount := coverageCount{}
	if f.Type != indexType {
		itemCount.frames = 1
	}
	if suppress {
		itemCount.suppress = 1
	}
	p.eligible = p.eligible.plus(itemCount)
	p.missingInRun = p.missingInRun.plus(itemCount)
	if valid {
		p.end = EndAtValidCommit
		if authorized {
			p.end = EndAtAuthenticatedCommit
		}
	}
	if authorized {
		if valid {
			p.authenticated = p.eligible
		} else {
			p.authenticated = p.authenticated.plus(p.missingInRun)
		}
		p.missingInRun = coverageCount{}
	}
	return mismatch, signatureOutcomes(f.Signatures, coverage)
}

func (p *forwardProgress) authenticity() AuthenticityState {
	if p.authenticated.frames == 0 {
		return AuthenticityUnauthenticated
	}
	if p.authenticated.frames == p.nonIndex {
		return AuthenticityAuthenticated
	}
	return AuthenticityPartlyAuthenticated
}
