// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// segmentAuth is the authentication of one segment (P6 section 7, "Coverage and
// authentication"; python/src/gts/v2/authentication.py, `authenticate_segment`): for
// each signature of each frame the first and the end of the ordinary frames it covers
// and whether it authenticates, the frames that are authenticated, and from them the
// authenticated_frames and the authenticity of the segment.
type segmentAuth struct {
	// signatures holds the coverage of the signatures of the frame at a position, in
	// the order of the frame's signature list.
	signatures map[int][]signatureCoverage
	// authenticated holds the positions of the authenticated frames.
	authenticated map[int]bool
	frames        uint64
	authenticity  AuthenticityState
}

// signatureCoverage is the coverage_first, coverage_end and authenticated of one
// signature. The coverage counts the ordinary frames that have an effective identifier.
type signatureCoverage struct {
	first, end    uint64
	authenticated bool
}

// authenticate judges the coverage of the signatures of readable segment index and the
// authentication of its frames. A segment whose opener is not readable is
// unauthenticated with no authenticated frame. The retirement of an algorithm is not
// judged.
func (b *resultBuild) authenticate(index int) *segmentAuth {
	s := b.wire.Segments[index]
	auth := &segmentAuth{
		signatures: make(map[int][]signatureCoverage), authenticated: make(map[int]bool),
		authenticity: AuthenticityUnauthenticated,
	}
	if s.headerOutcome() != openerReadable {
		return auth
	}
	valid := make(map[int]bool)
	for _, position := range s.CheckCommits().ValidCommits {
		valid[position] = true
	}
	type ordinary struct {
		position int
		frame    *Frame
		first    int
	}
	var frames []ordinary
	runEnds := make(map[int]int)
	runFirst, lastCommit := 0, -1
	for position, item := range s.Items {
		frame := item.Frame
		if frame == nil || frame.Transparent {
			continue
		}
		place := len(frames)
		if frame.EffectiveID == nil {
			runFirst = place
			continue
		}
		holds := frame.Link != Broken
		frames = append(frames, ordinary{position, frame, runFirst})
		results, authenticates := frameCoverage(frame, uint64(runFirst), uint64(place), valid[position], b.wire.trusted)
		if authenticates {
			if frame.Type == commitType {
				lastCommit = place
			} else {
				runEnds[runFirst] = place + 1
			}
		}
		if len(results) != 0 {
			auth.signatures[position] = results
		}
		if !holds {
			runFirst = place + 1
		}
	}
	var counted uint64
	for place, entry := range frames {
		authenticated := entry.frame.Link != Broken && (place <= lastCommit || place < runEnds[entry.first])
		if authenticated {
			auth.authenticated[entry.position] = true
		}
		if entry.frame.Type != indexType {
			counted++
			if authenticated {
				auth.frames++
			}
		}
	}
	switch {
	case auth.frames != 0 && auth.frames == counted:
		auth.authenticity = AuthenticityAuthenticated
	case auth.frames != 0:
		auth.authenticity = AuthenticityPartlyAuthenticated
	}
	return auth
}

// frameCoverage is fixed when the wire link, commit and R20 checks of the
// frame are settled. The returned interval counts ordinary frames.
func frameCoverage(frame *Frame, first, place uint64, validCommit bool, trusted map[Digest]bool) ([]signatureCoverage, bool) {
	var results []signatureCoverage
	authenticated := false
	for _, signature := range frame.Signatures {
		result := signatureCoverage{first: place, end: place}
		if frame.Link != Broken && signature.Status == SignatureValid {
			result.first, result.end = first, place+1
			result.authenticated = trusted[signature.KeyID] && (frame.Type != commitType || validCommit)
			authenticated = authenticated || result.authenticated
		}
		results = append(results, result)
	}
	return results, authenticated
}
