// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// suppressVerdict is the outcome of judging a suppress frame by P3-46.
type suppressVerdict int

const (
	// suppressFolds: the frame is not malformed and holds no value the reader
	// does not know.
	suppressFolds suppressVerdict = iota
	// suppressMalformed: the frame is malformed_value and is not folded.
	suppressMalformed
	// suppressUnknownValue: in a segment of a registry version above the
	// reader's, the first violation in byte order is an enumeration value or tag
	// the reader does not know. The frame is critical, so it gives
	// unsupported_critical and the fold of the segment stops (P2-59, P2-62).
	suppressUnknownValue
)

// suppressScan carries what the judgement of one suppress payload needs.
type suppressScan struct {
	digestLength int
	// newer is true for a segment of a registry version above the reader's.
	newer bool
	// forbidden records a leaf of tag 3 that holds no leaf of tag 2, a rule of
	// step 3 that is judged after every rule of step 2.
	forbidden bool
	// base is the capacity of the payload, so that the capacity of any slice cut
	// from it locates that slice in the payload. failedAt is the offset of the
	// first byte that decided the first violation.
	base, failedAt int
}

// fail records the violation decided at the start of the slice at, which is a
// slice of the payload.
func (sc *suppressScan) fail(at []byte) suppressVerdict {
	sc.failedAt = sc.base - cap(at)
	return suppressMalformed
}

// unregistered is the verdict for a tag outside the registry: a value that the
// reader does not know in a newer segment, and a malformed value otherwise.
func (sc *suppressScan) unregistered(at []byte) suppressVerdict {
	if sc.newer {
		sc.failedAt = sc.base - cap(at)
		return suppressUnknownValue
	}
	return sc.fail(at)
}

// judgeSuppress judges a suppress frame by P3-46 and step 1.4 of P3: the
// content record, then the payload against suppress_payload (every tag, digest
// length and grammar rule, the first violation in the order of the bytes), then
// the bytes after the one item, then entry_count against the number of
// entries, then the rule that a leaf of tag 3 holds a leaf of tag 2 at some
// depth. A frame that passes is not malformed; whether its entries hide
// anything is not judged here.
func (s Segment) judgeSuppress(content, payload []byte) suppressVerdict {
	verdict, _ := s.judgeSuppressAt(content, payload)
	return verdict
}

// judgeSuppressAt is judgeSuppress with the offset in the payload of the first
// byte that decided a violation. A violation in the content record, which
// precedes the payload, and one in the head of the list stand at offset 0; a
// violation that only the whole payload decides stands at its length.
func (s Segment) judgeSuppressAt(content, payload []byte) (suppressVerdict, int) {
	record, reason := array(content, 1)
	if reason != "" {
		return suppressMalformed, 0
	}
	entryCount, reason := uintValue(record.next())
	if reason != "" {
		return suppressMalformed, 0
	}
	end, reason := itemEnd(payload, 0)
	if reason != "" {
		return suppressMalformed, len(payload)
	}
	list, reason := typedHead(payload[:end], 4)
	if reason != "" {
		return suppressMalformed, 0
	}
	scan := suppressScan{digestLength: -1, newer: s.Opener.Registry > 2, base: cap(payload)}
	if s.Opener.HashAlgorithm == 1 {
		scan.digestLength = 32
	}
	rest := payload[list.end:end]
	var entries uint64
	for len(rest) > 0 {
		var verdict suppressVerdict
		if rest, verdict = scan.entry(rest); verdict != suppressFolds {
			return verdict, scan.failedAt
		}
		entries++
	}
	if end != len(payload) || entries != entryCount || scan.forbidden {
		return suppressMalformed, len(payload)
	}
	return suppressFolds, 0
}

// typedFailureBefore reports whether the typed grammar of the frame type finds
// a violation decided by bytes before the offset refusal of its decoded
// payload. The bindings and suppress frames have such grammars.
func (s *Segment) typedFailureBefore(f *frameFields, decoded []byte, refusal int) bool {
	switch f.Type {
	case bindingsType:
		return bindingsFailBefore(decoded, refusal)
	case suppressType:
		return suppressionFailBefore(decoded, refusal)
	default:
		return false
	}
}

// entry judges the suppression_entry at the start of data (P3 section 9.1) and
// returns the bytes after it.
func (sc *suppressScan) entry(data []byte) ([]byte, suppressVerdict) {
	entry, reason := array(data, 2)
	if reason != "" {
		return nil, sc.fail(data)
	}
	tagEnd, _ := itemEnd(entry.remaining, 0)
	kind, reason := uintValue(entry.remaining[:tagEnd])
	if reason != "" || kind == 0 {
		return nil, sc.fail(entry.remaining)
	}
	body := entry.remaining[tagEnd:]
	bodyEnd, bodyReason := itemEnd(body, 0)
	if bodyReason != "" {
		return nil, sc.fail(body)
	}
	after := body[bodyEnd:]
	var leaves int
	switch kind {
	case 1, 3, 4:
		rest, verdict := sc.leaf(body)
		if verdict == suppressFolds && len(rest) != len(after) {
			verdict = sc.fail(after)
		}
		return after, verdict
	case 2, 7:
		leaves = 3
	case 6:
		leaves = 2
	case 5:
		return after, sc.qualifiedName(body[:bodyEnd])
	case 8:
		return after, sc.binding(body[:bodyEnd])
	default:
		return nil, sc.unregistered(entry.remaining)
	}
	fields, reason := array(body, uint64(leaves+1))
	if reason != "" {
		return nil, sc.fail(body)
	}
	rest := fields.remaining
	for range leaves {
		var verdict suppressVerdict
		if rest, verdict = sc.leaf(rest); verdict != suppressFolds {
			return nil, verdict
		}
	}
	rest, verdict := sc.optionalLeaf(rest)
	if verdict == suppressFolds && len(rest) != len(after) {
		verdict = sc.fail(after)
	}
	return after, verdict
}

// qualifiedName judges [algorithm, digest]: the algorithm first, then the
// digest length that it fixes.
func (sc *suppressScan) qualifiedName(item []byte) suppressVerdict {
	fields, reason := array(item, 2)
	if reason != "" {
		return sc.fail(item)
	}
	head := fields.remaining
	algorithm, reason := uintValue(fields.next())
	switch {
	case reason != "" || algorithm == 0:
		return sc.fail(head)
	case algorithm != 1:
		return sc.unregistered(head)
	}
	digest := fields.remaining
	if _, reason := byteValue(fields.next(), 32); reason != "" {
		return sc.fail(digest)
	}
	return suppressFolds
}

// binding judges [term: leaf, referent: referent] (P3 section 7.1).
func (sc *suppressScan) binding(item []byte) suppressVerdict {
	fields, reason := array(item, 2)
	if reason != "" {
		return sc.fail(item)
	}
	rest, verdict := sc.leaf(fields.remaining)
	if verdict != suppressFolds {
		return verdict
	}
	referent, reason := array(rest, 2)
	if reason != "" {
		return sc.fail(rest)
	}
	tagEnd, _ := itemEnd(referent.remaining, 0)
	kind, reason := uintValue(referent.remaining[:tagEnd])
	value := referent.remaining[tagEnd:]
	switch {
	case reason != "" || kind == 0:
		return sc.fail(referent.remaining)
	case kind == 1:
		return sc.qualifiedName(value)
	case kind == 2 || kind == 3:
		if _, reason := byteValue(value, sc.digestLength); reason != "" {
			return sc.fail(value)
		}
		return suppressFolds
	}
	return sc.unregistered(referent.remaining)
}

// optionalLeaf judges option(leaf): [1] or [2, leaf].
func (sc *suppressScan) optionalLeaf(data []byte) ([]byte, suppressVerdict) {
	head, reason := typedHead(data, 4)
	if reason != "" || head.value == 0 {
		return nil, sc.fail(data)
	}
	values := itemValues{remaining: data[head.end:]}
	tag, reason := uintValue(values.next())
	switch {
	case reason != "" || tag != head.value:
		return nil, sc.fail(data)
	case tag == 1:
		return values.remaining, suppressFolds
	case tag == 2:
		return sc.leaf(values.remaining)
	}
	return nil, sc.fail(data)
}

// leaf judges the leaf at the start of data (P3 section 6.3) and returns the
// bytes after it. A leaf of tag 3 nests to any depth, so the descent keeps its
// own stack and no recursion depth bounds the leaf.
func (sc *suppressScan) leaf(data []byte) ([]byte, suppressVerdict) {
	type triple struct {
		left  int
		blank bool
	}
	var open []triple
	rest := data
	for {
		fields, reason := array(rest, 2)
		if reason != "" {
			return nil, sc.fail(rest)
		}
		tagEnd, _ := itemEnd(fields.remaining, 0)
		tag, reason := uintValue(fields.remaining[:tagEnd])
		if reason != "" || tag == 0 {
			return nil, sc.fail(fields.remaining)
		}
		body := fields.remaining[tagEnd:]
		var blank bool
		switch tag {
		case 1:
			end, _ := itemEnd(body, 0)
			if _, reason := uintValue(body[:end]); reason != "" {
				return nil, sc.fail(body)
			}
			rest = body[end:]
		case 2:
			end, _ := itemEnd(body, 0)
			pair, reason := array(body[:end], 2)
			if reason != "" {
				return nil, sc.fail(body)
			}
			_, first := byteValue(pair.next(), sc.digestLength)
			_, second := byteValue(pair.next(), -1)
			if first != "" || second != "" {
				return nil, sc.fail(body)
			}
			rest, blank = body[end:], true
		case 3:
			components, reason := array(body, 3)
			if reason != "" {
				return nil, sc.fail(body)
			}
			open = append(open, triple{left: 3})
			rest = components.remaining
			continue
		default:
			return nil, sc.unregistered(fields.remaining)
		}
		// A leaf is complete: count it in the triple that holds it, and close
		// each triple that it completes.
		for {
			if len(open) == 0 {
				return rest, suppressFolds
			}
			top := &open[len(open)-1]
			top.blank = top.blank || blank
			top.left--
			if top.left > 0 {
				break
			}
			if !top.blank {
				sc.forbidden = true
			}
			blank = true
			open = open[:len(open)-1]
		}
	}
}

// unknownCriticalStop reports whether the frame gives unsupported_critical by
// its type alone: a critical frame of a type above the sealed frame type in a
// segment of a registry version that the reader does not implement (P2-59). The
// fold of the segment stops there.
func (s Segment) unknownCriticalStop(frame *Frame) bool {
	return frame.Malformed == "" && frame.Critical && frame.Type > sealedType && s.Opener.Registry > 2
}

// foldedSuppress returns the item index of every folded suppress frame of the
// segment, clear or the inner frame of an opened sealed frame, in item order.
// A clear suppress frame is folded when its link holds, its payload is verified,
// the frame and its content pass P3-46, and the fold has not stopped. Sealed
// frames open only in a segment of registry version 2 or above. failed counts
// the failed openings of a segment key across the read.
func (s Segment) foldedSuppress(sealing SealingInput, capacity ReadCapacity, failed map[[32]byte]int) []int {
	if s.Opener.ID == nil || !s.openerReadable() {
		return nil
	}
	var folded []int
	var table []keyEntry
	var ordinal uint64
	stopped := false
	for i, item := range s.Items {
		frame := item.Frame
		if frame == nil {
			continue
		}
		if !stopped {
			switch {
			case frame.Type == suppressType:
				if frame.Malformed == "" && (frame.Link == Linked || frame.Link == Healed) &&
					frame.Payload.State == Verified {
					switch s.judgeSuppress(frame.Content, frame.Payload.Decoded) {
					case suppressFolds:
						folded = append(folded, i)
					case suppressUnknownValue:
						stopped = true
					}
				}
			case s.Opener.Registry < 2:
			case frame.Type == keysType:
				if entry, ok := s.keysEntry(i, table); ok {
					table = append(table, entry)
				}
			case frame.Type == sealedType:
				opened, stops := s.openSuppress(i, ordinal, table, sealing, capacity, failed)
				if opened {
					folded = append(folded, i)
				}
				stopped = stopped || stops
			}
			stopped = stopped || s.unknownCriticalStop(frame)
		}
		if !frame.Transparent && frame.EffectiveID != nil {
			ordinal++
		}
	}
	return folded
}

// authenticatedFrames returns, for each item of the segment, whether it is an
// authenticated frame (P6 section 7.2). An authenticating signature has the
// status valid, a key identifier in trusted and a frame whose link holds, and
// on a commit only when the commit is valid (valid holds the positions of the
// valid commits). A frame is authenticated when its link holds and either a
// valid authenticating commit stands at or after it, or an authenticating
// signature on a later or the same frame that is not a commit covers it through
// an unbroken run of frames whose links hold. A frame is detached only where
// reading resumes at a parity frame after a damaged region, which this reader
// does not do, so no frame is detached here. The retirement of an algorithm is
// not judged: the reader keeps no retirement table.
func (s Segment) authenticatedFrames(trusted []Digest, valid map[int]bool) []bool {
	authenticated := make([]bool, len(s.Items))
	var commitAfter, covered bool
	for i := len(s.Items) - 1; i >= 0; i-- {
		frame := s.Items[i].Frame
		if frame == nil || frame.Transparent || frame.EffectiveID == nil {
			continue
		}
		holds := frame.Link == Linked || frame.Link == Healed
		if !holds {
			covered = false
			continue
		}
		if frame.signed && (frame.Type != commitType || valid[i]) &&
			slices.ContainsFunc(frame.Signatures, func(result SignatureResult) bool {
				return result.Status == SignatureValid && slices.Contains(trusted, result.KeyID)
			}) {
			if frame.Type == commitType {
				commitAfter = true
			} else {
				covered = true
			}
		}
		authenticated[i] = commitAfter || covered
	}
	return authenticated
}

// unauthenticatedSuppress is the number of folded suppress frames of the file
// that are not authenticated (P7, VISIBILITY; PF-evidence check 7): a clear
// suppress frame is authenticated when it is an authenticated frame of its
// segment, and an inner suppress frame exactly when the sealed frame that
// carries it is.
func (r WireResult) unauthenticatedSuppress(trusted []Digest, sealing SealingInput) uint64 {
	failed := make(map[[32]byte]int)
	var count uint64
	for _, segment := range r.Segments {
		folded := segment.foldedSuppress(sealing, r.capacity, failed)
		if len(folded) == 0 {
			continue
		}
		valid := make(map[int]bool)
		for _, item := range segment.CheckCommits().ValidCommits {
			valid[item] = true
		}
		authenticated := segment.authenticatedFrames(trusted, valid)
		for _, item := range folded {
			if !authenticated[item] {
				count++
			}
		}
	}
	return count
}
