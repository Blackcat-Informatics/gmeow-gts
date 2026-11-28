// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "slices"

// suppressWellFormed judges a suppress frame by P3-46 and step 1.4 of P3: the
// content record, then the payload against suppress_payload (every tag, digest
// length and grammar rule), then entry_count against the number of entries,
// then the rule that a leaf of tag 3 holds a leaf of tag 2 at some depth. A
// frame that passes is not malformed; whether its entries hide anything is not
// judged here.
func (s Segment) suppressWellFormed(content, payload []byte) bool {
	record, reason := array(content, 1)
	if reason != "" {
		return false
	}
	entryCount, reason := uintValue(record.next())
	if reason != "" {
		return false
	}
	if end, reason := itemEnd(payload, 0); reason != "" || end != len(payload) {
		return false
	}
	list, reason := typedHead(payload, 4)
	if reason != "" || list.value != entryCount {
		return false
	}
	digestLength := -1
	if s.Opener.HashAlgorithm == 1 {
		digestLength = 32
	}
	rest := payload[list.end:]
	for range entryCount {
		var ok bool
		if rest, ok = suppressionEntry(rest, digestLength); !ok {
			return false
		}
	}
	return len(rest) == 0
}

// suppressionEntry judges the suppression_entry at the start of data (P3
// section 9.1) and returns the bytes after it.
func suppressionEntry(data []byte, digestLength int) ([]byte, bool) {
	entry, reason := array(data, 2)
	if reason != "" {
		return nil, false
	}
	tagEnd, _ := itemEnd(entry.remaining, 0)
	kind, reason := uintValue(entry.remaining[:tagEnd])
	if reason != "" {
		return nil, false
	}
	body := entry.remaining[tagEnd:]
	bodyEnd, bodyReason := itemEnd(body, 0)
	if bodyReason != "" {
		return nil, false
	}
	after := body[bodyEnd:]
	var leaves int
	var optional bool
	switch kind {
	case 1, 3, 4:
		rest, ok := leaf(body, digestLength)
		return after, ok && len(rest) == len(after)
	case 2, 7:
		leaves, optional = 3, true
	case 6:
		leaves, optional = 2, true
	case 5:
		return after, checkQualifiedName(body[:bodyEnd]) == ""
	case 8:
		return after, bindingBody(body[:bodyEnd], digestLength)
	default:
		return nil, false
	}
	fields, reason := array(body, uint64(leaves+1))
	if reason != "" {
		return nil, false
	}
	rest := fields.remaining
	for range leaves {
		var ok bool
		if rest, ok = leaf(rest, digestLength); !ok {
			return nil, false
		}
	}
	if optional {
		var ok bool
		if rest, ok = optionalLeaf(rest, digestLength); !ok {
			return nil, false
		}
	}
	return after, len(rest) == len(after)
}

// bindingBody judges [term: leaf, referent: referent] (P3 section 7.1).
func bindingBody(item []byte, digestLength int) bool {
	fields, reason := array(item, 2)
	if reason != "" {
		return false
	}
	rest, ok := leaf(fields.remaining, digestLength)
	if !ok {
		return false
	}
	referent, reason := array(rest, 2)
	if reason != "" {
		return false
	}
	tagEnd, _ := itemEnd(referent.remaining, 0)
	kind, reason := uintValue(referent.remaining[:tagEnd])
	value := referent.remaining[tagEnd:]
	switch {
	case reason != "":
		return false
	case kind == 1:
		return checkQualifiedName(value) == ""
	case kind == 2 || kind == 3:
		_, reason := byteValue(value, digestLength)
		return reason == ""
	}
	return false
}

// optionalLeaf judges option(leaf): [1] or [2, leaf].
func optionalLeaf(data []byte, digestLength int) ([]byte, bool) {
	head, reason := typedHead(data, 4)
	if reason != "" || head.value == 0 {
		return nil, false
	}
	values := itemValues{remaining: data[head.end:]}
	tag, reason := uintValue(values.next())
	switch {
	case reason != "" || tag != head.value:
		return nil, false
	case tag == 1:
		return values.remaining, true
	case tag == 2:
		return leaf(values.remaining, digestLength)
	}
	return nil, false
}

// leaf judges the leaf at the start of data (P3 section 6.3) and returns the
// bytes after it. A leaf of tag 3 nests to any depth, so the descent keeps its
// own stack and no recursion depth bounds the leaf.
func leaf(data []byte, digestLength int) ([]byte, bool) {
	type triple struct {
		left  int
		blank bool
	}
	var open []triple
	rest := data
	for {
		fields, reason := array(rest, 2)
		if reason != "" {
			return nil, false
		}
		tagEnd, _ := itemEnd(fields.remaining, 0)
		tag, reason := uintValue(fields.remaining[:tagEnd])
		if reason != "" {
			return nil, false
		}
		body := fields.remaining[tagEnd:]
		var blank bool
		switch tag {
		case 1:
			end, _ := itemEnd(body, 0)
			if _, reason := uintValue(body[:end]); reason != "" {
				return nil, false
			}
			rest = body[end:]
		case 2:
			end, _ := itemEnd(body, 0)
			pair, reason := array(body[:end], 2)
			if reason != "" {
				return nil, false
			}
			_, first := byteValue(pair.next(), digestLength)
			_, second := byteValue(pair.next(), -1)
			if first != "" || second != "" {
				return nil, false
			}
			rest, blank = body[end:], true
		case 3:
			components, reason := array(body, 3)
			if reason != "" {
				return nil, false
			}
			open = append(open, triple{left: 3})
			rest = components.remaining
			continue
		default:
			return nil, false
		}
		// A leaf is complete: count it in the triple that holds it, and close
		// each triple that it completes.
		for {
			if len(open) == 0 {
				return rest, true
			}
			top := &open[len(open)-1]
			top.blank = top.blank || blank
			top.left--
			if top.left > 0 {
				break
			}
			if !top.blank {
				return nil, false
			}
			blank = true
			open = open[:len(open)-1]
		}
	}
}

// unknownCriticalStop reports whether the frame gives unsupported_critical by
// its type alone: a critical frame of a type above the sealed frame type in a
// segment of a registry version that the reader does not implement. The fold of
// the segment stops there. An unsupported_critical from an enumeration value of
// a content record is not judged.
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
					frame.Payload.State == Verified && s.suppressWellFormed(frame.Content, frame.Payload.Decoded) {
					folded = append(folded, i)
				}
			case s.Opener.Registry < 2:
			case frame.Type == keysType:
				if entry, ok := s.keysEntry(i, table); ok {
					table = append(table, entry)
				}
			case frame.Type == sealedType:
				if s.openSuppress(i, ordinal, table, sealing, capacity, failed) {
					folded = append(folded, i)
				}
			}
			stopped = s.unknownCriticalStop(frame)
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
