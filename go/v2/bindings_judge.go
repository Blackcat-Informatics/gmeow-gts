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

// bindingsFailure returns the first typed failure of the grammar of a bindings
// payload that is decided by bytes before cutoff, or nil. The walk reads the
// records of the bytes before cutoff only; a cutoff at the payload end judges
// the whole payload, where missing bytes and trailing bytes are failures too.
// The checks that need more than the records (the count of records and the
// pairs of triple leaves) are not part of it.
func bindingsFailure(decoded []byte, cutoff int, version, reader uint64) *PayloadFailure {
	walk := recordWalk{data: decoded[:min(cutoff, len(decoded))], complete: cutoff >= len(decoded), version: version, reader: reader}
	if walk.bindings() == walkDone && walk.complete && walk.offset != len(walk.data) {
		walk.fail(WrongLength, walk.offset)
	}
	if walk.failure.Reason == "" {
		return nil
	}
	return &walk.failure
}

type recordWalk struct {
	data   []byte
	offset int
	// complete is true when data is the whole payload, so that a missing byte is
	// a failure and not a decision left to later bytes.
	complete bool
	// version is the registry version of the segment that holds the frame.
	version uint64
	// reader is the registry version the reader implements.
	reader uint64
	// failure is the first typed failure, set when a walk returns walkFailure.
	failure PayloadFailure
}

func (w *recordWalk) fail(reason Reason, offset int) walkStop {
	if w.failure.Reason == "" {
		w.failure = PayloadFailure{reason, offset}
	}
	return walkFailure
}

// head returns the argument of the head at the cursor, which must have major
// type expected, under the deterministic head rules of P1 1.1.
func (w *recordWalk) head(expected byte) (uint64, walkStop) {
	start := w.offset
	h, reason := readHead(w.data, start)
	switch {
	case reason == TornTail && !w.complete:
		return 0, walkSilent
	case reason != "":
		return 0, w.fail(WrongLength, min(start+1, len(w.data)))
	case h.major <= 4 && (h.indefinite || !h.shortest):
		return 0, w.fail(NotDeterministic, start)
	case h.major != expected:
		return 0, w.fail(WrongType, start)
	}
	w.offset = h.end
	return h.value, walkDone
}

// record reads a record of arity fields: wrong_length at its head when the
// array has another length.
func (w *recordWalk) record(arity uint64) walkStop {
	start := w.offset
	size, stop := w.head(4)
	if stop != walkDone {
		return stop
	}
	if size != arity {
		return w.fail(WrongLength, start)
	}
	return walkDone
}

// byteString reads a byte string of length bytes when length is not negative:
// wrong_length at its head for another length.
func (w *recordWalk) byteString(length int64) walkStop {
	start := w.offset
	size, stop := w.head(2)
	if stop != walkDone {
		return stop
	}
	if length >= 0 && size != uint64(length) {
		return w.fail(WrongLength, start)
	}
	if size > uint64(len(w.data)-w.offset) {
		if w.complete {
			return w.fail(WrongLength, w.offset)
		}
		return walkSilent
	}
	w.offset += int(size)
	return walkDone
}

// code reads a content code from 1 to last: unregistered_value for zero. A
// larger code is judged by P1 section 2.7 (see unknownCode): no version
// registers one here, so it is unregistered_value, except in a segment above the
// reader's version, which the walk does not judge.
func (w *recordWalk) code(last uint64) (uint64, walkStop) {
	start := w.offset
	code, stop := w.head(0)
	switch {
	case stop != walkDone:
		return 0, stop
	case code < 1:
		return 0, w.fail(UnregisteredValue, start)
	case code > last:
		if reason, decided := unknownCode(w.version, w.reader, 0); decided {
			return 0, w.fail(reason, start)
		}
		return 0, walkSilent
	}
	return code, walkDone
}

// tag reads the tag of a two-element record: wrong_length at the head for an
// empty array, then the code, then wrong_length at the head for any size
// other than two.
func (w *recordWalk) tag(last uint64) (uint64, walkStop) {
	start := w.offset
	size, stop := w.head(4)
	if stop != walkDone {
		return 0, stop
	}
	if size == 0 {
		return 0, w.fail(WrongLength, start)
	}
	code, stop := w.code(last)
	if stop != walkDone {
		return 0, stop
	}
	if size != 2 {
		return 0, w.fail(WrongLength, start)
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

// suppressionFailure returns the first typed failure of the grammar of a
// suppression payload that is decided by bytes before cutoff, or nil. The walk
// reads no byte at or after cutoff, as bindingsFailure does; a cutoff at the
// payload end judges the whole payload, where missing and trailing bytes are
// failures too.
func suppressionFailure(decoded []byte, cutoff int, version, reader uint64) *PayloadFailure {
	complete := cutoff >= len(decoded)
	walk := recordWalk{data: decoded[:min(cutoff, len(decoded))], complete: complete, version: version, reader: reader}
	count, stop := walk.head(4)
	for index := uint64(0); stop == walkDone && index < count; index++ {
		stop = walk.suppression()
	}
	if stop == walkDone && complete && walk.offset != len(walk.data) {
		walk.fail(WrongLength, walk.offset)
	}
	if walk.failure.Reason == "" {
		return nil
	}
	return &walk.failure
}
