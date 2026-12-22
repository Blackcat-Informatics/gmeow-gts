// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

const (
	// IndexOffsets identifies an offsets table that disagrees with the item walk.
	IndexOffsets Reason = "index_offsets"
	// IndexLocator identifies a locator that does not name the last typed index.
	IndexLocator Reason = "index_locator"
	// SnapshotLocator identifies a snapshot locator whose publication close is
	// contradicted (P1 section 2.6a).
	SnapshotLocator Reason = "snapshot_locator"
)

const (
	// snapshotType is the frame type of a native snapshot frame (P10 QD-2).
	snapshotType = 19
	// closeLimit bounds the bytes of a publication close before its locator (P10 QD-3).
	closeLimit = 418
	// pageLimit bounds a directory page and the decoded manifest a root names (P10 QD-3).
	pageLimit = 4096
	// snapshotRegistry is the first registry version that holds item kind 6.
	snapshotRegistry = 3
)

func (s *Segment) checkClosing(data []byte) {
	lastIndex := -1
	var offsetsSeen, locatorSeen, snapshotSeen bool
	for i := range s.Items {
		item := &s.Items[i]
		final := i == len(s.Items)-1
		switch item.Kind {
		case FrameItem:
			if frame := item.Frame; frame != nil && frame.isIndex() {
				lastIndex = item.Offset
			}
		case OffsetsItem:
			finalLocator := i == len(s.Items)-2 && s.Items[i+1].Kind == LocatorItem
			if offsetsSeen || locatorSeen || snapshotSeen || (!final && !finalLocator) {
				item.Reason = UnorderedOrRepeated
			} else {
				var holds bool
				holds, item.Reason = checkOffsets(data[item.Offset:item.End], s.Items[:i])
				if item.Reason == "" && !holds {
					item.ClosingClaimFailure = IndexOffsets
				}
			}
			offsetsSeen = true
		case LocatorItem:
			if locatorSeen || snapshotSeen || !final {
				item.Reason = UnorderedOrRepeated
			} else {
				var distance uint64
				distance, item.Reason = locatorDistance(data[item.Offset:item.End])
				if item.Reason == "" && (lastIndex < 0 || distance != uint64(item.Offset-lastIndex)) {
					item.ClosingClaimFailure = IndexLocator
				}
			}
			locatorSeen = true
		case SnapshotLocatorItem:
			if i != 3 || !final || offsetsSeen || locatorSeen || snapshotSeen {
				item.Reason = UnorderedOrRepeated
			} else {
				evidence := publicationClose{start: s.Items[0].Offset, opener: s.Opener, header: s.Items[0].Kind == HeaderItem && s.Items[0].Reason == ""}
				for _, earlier := range s.Items[1:i] {
					evidence.add(earlier, data[earlier.Offset:earlier.End])
				}
				item.Reason, item.ClosingClaimFailure, s.publication = evidence.judgeLocator(*item, data[item.Offset:item.End])
			}
			snapshotSeen = true
		}
	}
}

func checkOffsets(body []byte, preceding []Item) (bool, Reason) {
	fields, reason := array(body, 2)
	if reason != "" {
		return false, reason
	}
	fields.next() // The classifier checked the item kind.
	list := fields.next()
	h, reason := typedHead(list, 4)
	if reason != "" {
		return false, reason
	}
	lengths := itemValues{remaining: list[h.end:]}
	matches := h.value == uint64(len(preceding))
	for ordinal := 0; len(lengths.remaining) != 0; ordinal++ {
		claimed, reason := uintValue(lengths.next())
		if reason != "" {
			return false, reason
		}
		if matches && claimed != uint64(preceding[ordinal].End-preceding[ordinal].Offset) {
			matches = false
		}
	}
	return matches, ""
}

// locatorDistance checks the grammar of a locator or snapshot locator record and
// returns its distance. Both write the distance in the eight-byte head.
func locatorDistance(body []byte) (uint64, Reason) {
	fields, reason := array(body, 2)
	if reason != "" {
		return 0, reason
	}
	fields.next()
	raw := fields.next()
	h, _ := readHead(raw, 0)
	if h.major != 0 {
		_, reason := typedHead(raw, 0)
		return 0, reason
	}
	// The locator is the exception to the shortest unsigned head rule.
	if raw[0] != 0x1b {
		return 0, NotDeterministic
	}
	return h.value, ""
}

// snapshotItemKind states how an item of kind 6 classifies in a segment (P1 section 2.2, step 4).
type snapshotItemKind uint8

const (
	// snapshotUnregistered: the reader's registry has no kind 6 and the general rule applies.
	snapshotUnregistered snapshotItemKind = iota
	// snapshotForbidden: the reader registers kind 6 and the segment's header predates it.
	snapshotForbidden
	// snapshotRegistered: the segment and the reader both register kind 6.
	snapshotRegistered
)

func snapshotKindIn(segment, reader uint64) snapshotItemKind {
	switch {
	case reader < snapshotRegistry:
		return snapshotUnregistered
	case segment < snapshotRegistry:
		return snapshotForbidden
	}
	return snapshotRegistered
}

// publicationClose is the evidence the close check of P1 section 2.6a reads: the
// opener of a segment and its items at positions 1 and 2, each with its complete
// bytes. A reader may omit the bytes of an item that ends more than closeLimit
// bytes after the opener, because the extent of that close is already contradicted.
type publicationClose struct {
	start  int
	opener Opener
	header bool
	items  []closeItem
}

// closeItem is an item of a publication close with its complete bytes, or nil
// when the reader omitted them.
type closeItem struct {
	item Item
	raw  []byte
}

func (c *publicationClose) add(item Item, raw []byte) {
	if len(c.items) < 2 {
		c.items = append(c.items, closeItem{item: item, raw: raw})
	}
}

type closeVerdict uint8

const (
	closePublished closeVerdict = iota
	closePrevented
	closeContradicted
)

// judgeLocator applies the grammar and close checks of P1 section 2.6a to a
// correctly placed snapshot locator. It returns the grammar reason, the claim
// failure and, when every check succeeds, the publication pin.
func (c *publicationClose) judgeLocator(item Item, body []byte) (Reason, Reason, *Digest) {
	distance, reason := locatorDistance(body)
	if reason != "" {
		return reason, "", nil
	}
	failure, pin := c.claim(item.Offset, distance)
	return "", failure, pin
}

// claim judges the close of a snapshot locator at offset whose grammar holds. It
// returns the claim failure or, when every check succeeds, the publication pin.
func (c *publicationClose) claim(offset int, distance uint64) (Reason, *Digest) {
	switch verdict, pin := c.judge(offset, distance); verdict {
	case closeContradicted:
		return SnapshotLocator, nil
	case closePublished:
		return "", &pin
	}
	return "", nil
}

// judge compares the distance with the observed opener and checks the header,
// root and commit against the dedicated close of P10 QD-3 and QD-5. A check that
// capacity prevents supplies no evidence; it withholds the publication only.
func (c *publicationClose) judge(locator int, distance uint64) (closeVerdict, Digest) {
	extent := locator - c.start
	o := c.opener
	if distance != uint64(extent) || extent > closeLimit || len(c.items) != 2 ||
		!c.header || o.ID == nil || o.Registry != snapshotRegistry || o.Profile != 0 || o.Canonical != 0 || o.Lineage != nil {
		return closeContradicted, Digest{}
	}
	root, verdict := judgeSnapshotRoot(c.items[0])
	if verdict == closeContradicted {
		return verdict, Digest{}
	}
	var r prefixRange
	r.push(*o.ID)
	r.push(root)
	pin, commit := plainFrame(root, commitType, r.commitContent(), nil)
	commit = append(commit, 0x80)
	if next := c.items[1]; next.item.Kind != FrameItem || !bytes.Equal(next.raw, commit) {
		return closeContradicted, Digest{}
	}
	return verdict, pin
}

// judgeSnapshotRoot checks the native role-1 root of a publication close and
// returns its identifier.
func judgeSnapshotRoot(c closeItem) (Digest, closeVerdict) {
	f := c.item.Frame
	if c.item.Kind != FrameItem || f == nil || f.Malformed != "" || f.Link != Linked || f.EffectiveID == nil || c.raw == nil {
		return Digest{}, closeContradicted
	}
	id := *f.EffectiveID
	fields, _ := array(c.raw, 11) // The classifier checked the envelope head.
	var element [11][]byte
	for i := range element {
		element[i] = fields.next()
	}
	if !bytes.Equal(element[1], []byte{snapshotType}) || element[2][0] != 0xf4 || element[3][0] != 0xf4 ||
		!bytes.Equal(element[4], []byte{0x80}) || !bytes.Equal(element[7], []byte{0x81, 1}) || !bytes.Equal(element[10], []byte{0x80}) {
		return id, closeContradicted
	}
	switch f.Payload.State {
	case Unchecked:
		return id, closePrevented
	case Damaged:
		return id, closeContradicted
	}
	payload := strictValues{data: element[8]}
	length := payload.head(2)
	if payload.bad || uint64(len(payload.data)-payload.at) != length {
		return id, closeContradicted
	}
	if !snapshotRootShape(payload.data[payload.at:], uint64(c.item.Offset)) {
		return id, closeContradicted
	}
	return id, closePublished
}

// snapshotRootShape checks the decoded root payload [1, [1, option(binding), located]]
// whose locations are relative to origin, the first byte of the root frame.
func snapshotRootShape(payload []byte, origin uint64) bool {
	v := strictValues{data: payload}
	v.record(2)
	v.equal(1)
	v.record(3)
	v.equal(1)
	if v.option() {
		v.record(4)
		v.digest()
		if variant := v.uint(); variant != 1 && variant != 2 {
			v.bad = true
		}
		if _, decoded := v.located(origin); decoded > pageLimit {
			v.bad = true
		}
		if v.option() {
			v.located(origin)
		}
	}
	if encoded, decoded := v.located(origin); max(encoded, decoded) > pageLimit {
		v.bad = true
	}
	return !v.bad && v.at == len(v.data)
}

// strictValues reads deterministically encoded values in sequence and records
// the first violation in bad. Every read after a violation returns zero.
type strictValues struct {
	data []byte
	at   int
	bad  bool
}

func (v *strictValues) head(major byte) uint64 {
	if v.bad {
		return 0
	}
	h, reason := readHead(v.data, v.at)
	if reason != "" || h.major != major || !h.shortest || h.indefinite {
		v.bad = true
		return 0
	}
	v.at = h.end
	return h.value
}

func (v *strictValues) record(length uint64) {
	if v.head(4) != length {
		v.bad = true
	}
}

func (v *strictValues) uint() uint64 { return v.head(0) }

func (v *strictValues) equal(value uint64) {
	if v.uint() != value {
		v.bad = true
	}
}

func (v *strictValues) digest() {
	if v.head(2) != uint64(len(Digest{})) || len(v.data)-v.at < len(Digest{}) {
		v.bad = true
		return
	}
	v.at += len(Digest{})
}

// option reads the head of option(x) and reports whether x follows.
func (v *strictValues) option() bool {
	length := v.head(4)
	tag := v.uint()
	if length != tag || tag != 1 && tag != 2 {
		v.bad = true
	}
	return !v.bad && tag == 2
}

// located reads [payload_digest, back, encoded_length, decoded_length] and requires
// 0 < encoded_length <= back <= origin (P10 QD-2).
func (v *strictValues) located(origin uint64) (encoded, decoded uint64) {
	v.record(4)
	v.digest()
	back, encoded, decoded := v.uint(), v.uint(), v.uint()
	if encoded == 0 || encoded > back || back > origin {
		v.bad = true
	}
	return encoded, decoded
}
