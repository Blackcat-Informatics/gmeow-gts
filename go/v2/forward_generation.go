// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// mapGeneration walks just the key/value boundaries of the first legacy map.
// An invalid key or value can be arbitrarily large. Its contents are skipped.
type mapGeneration struct {
	head    partialHead
	framer  itemFramer
	key     versionKeyCapture
	stage   uint8
	grammar Grammar
	version uint64
}

const (
	dispatchHead uint8 = iota
	taggedMap
	dispatchKey
	dispatchValue
	versionHead
	dispatchDone
)

func (m *mapGeneration) feed(data []byte) {
	for len(data) > 0 && m.stage != dispatchDone {
		switch m.stage {
		case dispatchHead, taggedMap, versionHead:
			n, h, reason := m.head.read(data)
			data = data[n:]
			if reason == TornTail {
				return
			}
			if reason != "" {
				m.stage = dispatchDone
				return
			}
			switch {
			case m.stage == versionHead:
				if h.major == 0 {
					m.grammar, m.version = LegacyGrammar, h.value
				}
				m.stage = dispatchDone
			case m.stage == dispatchHead && h.major == 6 && h.value == 55799:
				m.stage = taggedMap
			case h.major == 5:
				m.stage = dispatchKey
			default:
				m.stage = dispatchDone
			}
		case dispatchKey, dispatchValue:
			if m.stage == dispatchKey && m.framer.depth == 0 && m.framer.body == 0 && m.framer.head.have == 0 && data[0] == 0xff {
				m.stage = dispatchDone
				return
			}
			n, reason := m.framer.advance(data, 0)
			if m.stage == dispatchKey {
				m.key.feed(data[:n])
			}
			data = data[n:]
			if reason != "" {
				return
			}
			m.framer = itemFramer{}
			if m.stage == dispatchValue {
				m.stage = dispatchKey
			} else {
				m.stage = dispatchValue
				if m.key.seen && !m.key.invalid {
					m.stage = versionHead
				}
				m.key = versionKeyCapture{}
			}
		}
	}
}

type versionKeyCapture struct {
	head                           partialHead
	started, chunks, seen, invalid bool
	left                           uint64
}

func (v *versionKeyCapture) feed(data []byte) {
	for len(data) > 0 && !v.invalid {
		if v.left != 0 {
			if v.seen || v.left != 1 || data[0] != 'v' {
				v.invalid = true
				return
			}
			v.seen = true
			v.left = 0
			data = data[1:]
			continue
		}
		n, h, reason := v.head.read(data)
		data = data[n:]
		if reason == TornTail {
			return
		}
		if reason != "" {
			v.invalid = true
			return
		}
		if v.started && v.chunks && h.major == 7 {
			return
		}
		if h.major != 3 {
			v.invalid = true
			return
		}
		if !v.started {
			v.started, v.chunks = true, h.indefinite
		}
		if !h.indefinite {
			v.left = h.value
		}
	}
}
