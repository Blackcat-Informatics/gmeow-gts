// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

type signatureField byte

const (
	listHead signatureField = iota
	recordHead
	algorithmHead
	keyIDHead
	keyIDBody
	valueHead
	valueBody
	listComplete
)

const signatureOrderPrefix = 3373

// signatureList checks P6 §1 in byte order, including for lists too large for
// R20 to use. The preceding order key is overwritten as each octet is compared.
// Its longest encoding has a one-byte record head, a nine-byte algorithm, a
// 34-byte key identifier, a nine-byte value head and the bounded value prefix.
type signatureList struct {
	newer                    bool
	sawUnassigned            bool
	field                    signatureField
	head                     partialHead
	reason                   Reason
	remaining                uint64
	at, bodyLeft, valueSize  uint64
	algorithm                uint64
	keyID                    Digest
	orderKey                 [1 + 9 + 34 + 9 + signatureOrderPrefix]byte
	written, previous, order int
	// A consumer retaining R20 inputs borrows value bytes from the source after
	// the record passes its order check. A grammar-only walk needs no sink.
	emit func(algorithm uint64, id Digest, start, end uint64)
}

func (s *signatureList) keyBytes(part []byte) {
	shared := min(len(part), max(0, s.previous-s.written))
	if s.previous != 0 && s.order == 0 {
		s.order = bytes.Compare(part[:shared], s.orderKey[s.written:s.written+shared])
		if s.order == 0 && shared < len(part) {
			s.order = 1
		}
	}
	copy(s.orderKey[s.written:s.written+len(part)], part)
	s.written += len(part)
}

func (s *signatureList) finishRecord() {
	if s.previous != 0 && (s.order < 0 || s.order == 0 && s.written <= s.previous) {
		s.reason = UnorderedOrRepeated
		return
	}
	if s.emit != nil {
		s.emit(s.algorithm, s.keyID, s.at-s.valueSize, s.at)
	}
	s.previous, s.written, s.order = s.written, 0, 0
	s.remaining--
	s.field = recordHead
	if s.remaining == 0 {
		s.field = listComplete
	}
}

func (s *signatureList) startField(h head) {
	major := [...]byte{listHead: 4, recordHead: 4, algorithmHead: 0, keyIDHead: 2, valueHead: 2}
	switch {
	case h.major <= 4 && !h.shortest:
		s.reason = NotDeterministic
	case h.major != major[s.field]:
		s.reason = WrongType
	case s.field == listHead:
		s.remaining = h.value
		s.field = recordHead
		if h.value == 0 {
			s.field = listComplete
		}
		return
	case s.field == recordHead && h.value != 3, s.field == keyIDHead && h.value != 32:
		s.reason = WrongLength
	case s.field == algorithmHead && (h.value < CompositeAlgorithm || !s.newer && h.value > CompositeAlgorithm):
		s.reason = UnregisteredValue
	}
	if s.reason != "" {
		return
	}
	s.keyBytes(s.head.bytes[:h.end])
	switch s.field {
	case algorithmHead:
		s.algorithm = h.value
		if h.value > CompositeAlgorithm {
			s.sawUnassigned = true
		}
	case keyIDHead:
		s.bodyLeft = h.value
	case valueHead:
		s.valueSize, s.bodyLeft = h.value, h.value
		if h.value == 0 {
			s.finishRecord()
			return
		}
	}
	s.field++
}

// feed consumes fragments of the delimited field. They may be discarded or
// reused by the caller immediately after the call.
func (s *signatureList) feed(data []byte) {
	for len(data) > 0 && s.reason == "" {
		switch s.field {
		case listComplete:
			s.reason = WrongLength
		case keyIDBody, valueBody:
			n := int(min(uint64(len(data)), s.bodyLeft))
			part := data[:n]
			if s.field == keyIDBody {
				copy(s.keyID[32-s.bodyLeft:], part)
				s.keyBytes(part)
			} else if offset := s.valueSize - s.bodyLeft; offset < signatureOrderPrefix {
				s.keyBytes(part[:min(uint64(n), signatureOrderPrefix-offset)])
			}
			s.bodyLeft -= uint64(n)
			s.at += uint64(n)
			data = data[n:]
			if s.bodyLeft == 0 {
				if s.field == keyIDBody {
					s.field = valueHead
				} else {
					s.finishRecord()
				}
			}
		default:
			n, h, reason := s.head.read(data)
			s.at += uint64(n)
			data = data[n:]
			if reason == TornTail {
				return
			}
			if reason != "" {
				s.reason = reason
				return
			}
			s.startField(h)
		}
	}
}

func (s *signatureList) verdict() Reason {
	if s.reason == "" && s.field != listComplete {
		return TornTail
	}
	return s.reason
}

func (s *signatureList) decode(item []byte, retain bool) []SignatureRecord {
	var records []SignatureRecord
	if retain {
		s.emit = func(algorithm uint64, id Digest, start, end uint64) {
			records = append(records, SignatureRecord{Algorithm: algorithm, KeyID: id, Value: item[start:end]})
		}
	}
	s.feed(item)
	if s.verdict() != "" {
		return nil
	}
	return records
}
