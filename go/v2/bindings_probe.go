// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// bindingsType is the frame type whose payload is a list of bindings (P3 7.1).
const bindingsType = 6

// walkStop says how a walk of a bindings payload ends early: with a typed
// failure (P1 6.3) at an offset before the end of the readable bytes, or
// silently, when it needs a byte it cannot read or meets a code of a later
// registry version.
type walkStop int

const (
	walkDone walkStop = iota
	walkFailure
	walkSilent
)

// bindingsFailBefore reports whether the grammar of a bindings payload has a
// typed failure at a byte offset before refused, the first item deeper than
// the nesting limit. The walk reads the records of the bytes before refused
// only. The checks that need the whole payload (the count of records,
// trailing bytes, the pairs of triple leaves) are not part of it.
func bindingsFailBefore(decoded []byte, refused int) bool {
	walk := recordWalk{data: decoded[:min(refused, len(decoded))]}
	return walk.bindings() == walkFailure
}

type recordWalk struct {
	data   []byte
	offset int
}

// head returns the argument of the head at the cursor, which must have major
// type expected, under the deterministic head rules of P1 1.1.
func (w *recordWalk) head(expected byte) (uint64, walkStop) {
	h, reason := readHead(w.data, w.offset)
	switch {
	case reason == TornTail:
		return 0, walkSilent
	case reason != "", h.indefinite, h.major <= 4 && !h.shortest, h.major != expected:
		return 0, walkFailure
	}
	w.offset = h.end
	return h.value, walkDone
}

// record reads a record of arity fields: wrong_length at its head when the
// array has another length.
func (w *recordWalk) record(arity uint64) walkStop {
	size, stop := w.head(4)
	if stop != walkDone {
		return stop
	}
	if size != arity {
		return walkFailure
	}
	return walkDone
}

// byteString reads a byte string of length bytes when length is not negative:
// wrong_length at its head for another length.
func (w *recordWalk) byteString(length int64) walkStop {
	size, stop := w.head(2)
	if stop != walkDone {
		return stop
	}
	if length >= 0 && size != uint64(length) {
		return walkFailure
	}
	if size > uint64(len(w.data)-w.offset) {
		return walkSilent
	}
	w.offset += int(size)
	return walkDone
}

// code reads a content code from 1 to last: unregistered_value for zero. A
// larger code belongs to a later registry version, which the walk does not
// judge.
func (w *recordWalk) code(last uint64) (uint64, walkStop) {
	code, stop := w.head(0)
	switch {
	case stop != walkDone:
		return 0, stop
	case code < 1:
		return 0, walkFailure
	case code > last:
		return 0, walkSilent
	}
	return code, walkDone
}

// tag reads the tag of a two-element record: wrong_length at the head for an
// empty array, then the code, then wrong_length at the head for any size
// other than two.
func (w *recordWalk) tag(last uint64) (uint64, walkStop) {
	size, stop := w.head(4)
	if stop != walkDone {
		return 0, stop
	}
	if size == 0 {
		return 0, walkFailure
	}
	code, stop := w.code(last)
	if stop != walkDone {
		return 0, stop
	}
	if size != 2 {
		return 0, walkFailure
	}
	return code, walkDone
}

// leaf reads the preorder of the nodes of a leaf, each a tagged record.
func (w *recordWalk) leaf() walkStop {
	for pending := 1; pending > 0; pending-- {
		kind, stop := w.tag(3)
		if stop != walkDone {
			return stop
		}
		switch kind {
		case 1:
			_, stop = w.head(0)
		case 2:
			if stop = w.record(2); stop == walkDone {
				if stop = w.byteString(32); stop == walkDone {
					stop = w.byteString(-1)
				}
			}
		default:
			stop = w.record(3)
			pending += 3
		}
		if stop != walkDone {
			return stop
		}
	}
	return walkDone
}

// blob reads a blob reference: a record of two fields, the code 1 and a digest.
func (w *recordWalk) blob() walkStop {
	if stop := w.record(2); stop != walkDone {
		return stop
	}
	if _, stop := w.code(1); stop != walkDone {
		return stop
	}
	return w.byteString(32)
}

func (w *recordWalk) referent() walkStop {
	kind, stop := w.tag(3)
	if stop != walkDone {
		return stop
	}
	if kind == 1 {
		return w.blob()
	}
	return w.byteString(32)
}

// binding reads [term: leaf, referent: referent] (P3 section 7.1).
func (w *recordWalk) binding() walkStop {
	if stop := w.record(2); stop != walkDone {
		return stop
	}
	if stop := w.leaf(); stop != walkDone {
		return stop
	}
	return w.referent()
}

func (w *recordWalk) bindings() walkStop {
	count, stop := w.head(4)
	if stop != walkDone {
		return stop
	}
	for range count {
		if stop = w.binding(); stop != walkDone {
			return stop
		}
	}
	return walkDone
}

// option reads the optional trailing leaf of a suppression: an array of one
// field with the code 1, or of two fields with the code 2 and a leaf.
func (w *recordWalk) option() walkStop {
	arity, stop := w.head(4)
	switch {
	case stop != walkDone:
		return stop
	case arity == 0:
		return walkFailure
	}
	code, stop := w.head(0)
	switch {
	case stop != walkDone:
		return stop
	case code < 1 || code > 2 || code != arity:
		return walkFailure
	case code == 2:
		return w.leaf()
	}
	return walkDone
}

// suppression reads the entry of a suppression payload (P3 section 9.1).
func (w *recordWalk) suppression() walkStop {
	kind, stop := w.tag(8)
	if stop != walkDone {
		return stop
	}
	switch kind {
	case 1, 3, 4:
		return w.leaf()
	case 5:
		return w.blob()
	case 8:
		return w.binding()
	}
	width := uint64(3)
	if kind == 6 {
		width = 2
	}
	if stop = w.record(width + 1); stop != walkDone {
		return stop
	}
	for range width {
		if stop = w.leaf(); stop != walkDone {
			return stop
		}
	}
	return w.option()
}

// suppressionFailBefore reports whether the suppression grammar of a payload has
// a typed failure at a byte before refused, the first item deeper than the limit.
// It reads no byte at or after refused.
func suppressionFailBefore(decoded []byte, refused int) bool {
	walk := recordWalk{data: decoded[:min(refused, len(decoded))]}
	count, stop := walk.head(4)
	if stop != walkDone {
		return stop == walkFailure
	}
	for range count {
		if stop = walk.suppression(); stop != walkDone {
			return stop == walkFailure
		}
	}
	return false
}
