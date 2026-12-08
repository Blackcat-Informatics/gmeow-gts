// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"errors"
	"fmt"
)

// This file is the reader with the access forward (P7 section 3.8): the stream point
// of an input at an input point and the incremental reader that hands the points of a
// stream over as bytes arrive.
//
// A stream point is a function of the bytes before its input point, of the capacity, of
// the inputs, of end and of a failed read alone (P7-58), so the reader keeps the bytes
// received and states each point from them: the result of a prefix that ends at an item
// boundary is the result of that prefix read as a file, which the whole-read procedure
// gives under the access forward (stream_result.go).

// StreamPoint is the value of a stream read at an input point (P7 section 3.8, THE
// STREAM POINT).
type StreamPoint struct {
	// At is the input point: the number of bytes received.
	At uint64
	// End is true exactly when the caller declared the end of the input at At.
	End    bool
	Result ReadResult
	// Listing is the arrival listing at the last item boundary.
	Listing []ArrivalItem
}

// ErrStreamEnded is returned by a stream reader that was asked to continue after a read
// stopped or failed.
var ErrStreamEnded = errors.New("v2: the stream read has ended")

// StreamAt returns the stream point of data, the whole input, at the input point at, with
// end as declared. The capacity access is set to forward. A read that a debit of the
// work budget or the caller's signal stopped has no stream point: the function returns
// that ReadStopped. A sealing input that is not valid has none either; the function
// returns it as the error.
func StreamAt(data []byte, at int, end bool, capacity ReadCapacity, inputs ReadInputs) (StreamPoint, *ReadStopped, error) {
	if at < 0 || at > len(data) {
		return StreamPoint{}, nil, fmt.Errorf("v2: input point %d is outside the %d bytes of the input", at, len(data))
	}
	capacity.Access = AccessForward
	prefix := data[:at]
	result, frames, stop, err := forwardRead(prefix, capacity, inputs)
	if stop != nil || err != nil {
		return StreamPoint{}, stop, err
	}
	boundary := lastBoundary(prefix, capacity, result)
	point := StreamPoint{At: uint64(at), End: end}
	var inner ReadResult
	if boundary != at {
		// The listing and, before the end, the result are those of the bytes up to the
		// last item boundary.
		innerFrames := []arrivalFrame(nil)
		if inner, innerFrames, stop, err = forwardRead(prefix[:boundary], capacity, inputs); stop != nil || err != nil {
			return StreamPoint{}, stop, err
		}
		frames = innerFrames
	}
	switch {
	case end || boundary == at || endsReadAtPoint(result):
		point.Result = result
	case boundary == 0:
		point.Result = emptyStreamResult(result)
	default:
		point.Result = inner
	}
	point.Listing = listingAt(frames, boundary)
	return point, nil, nil
}

// forwardRead reads prefix as a file with the access forward and returns its result
// and the arrival frames.
func forwardRead(prefix []byte, capacity ReadCapacity, inputs ReadInputs) (ReadResult, []arrivalFrame, *ReadStopped, error) {
	wire := ReadWith(prefix, capacity, inputs)
	sink := newArrivalSink()
	built, stop, b := buildReadResult(wire, capacity, inputs, sink)
	switch {
	case stop != nil:
		return ReadResult{}, nil, stop, nil
	case wire.Refused != nil:
		return ReadResult{}, nil, nil, fmt.Errorf("v2: sealing input refused: %w", wire.Refused)
	case wire.Failed != nil:
		return ReadResult{}, nil, nil, fmt.Errorf("v2: read failed: %w", wire.Failed)
	}
	result := forwardResult(built)
	return result, arrivalFrames(b, sink, result), nil, nil
}

// lastBoundary is the last item boundary of the prefix that the reader establishes: the
// end of its last complete item, which a resync item that was accepted can follow bytes
// that were not delimited.
func lastBoundary(prefix []byte, capacity ReadCapacity, result ReadResult) int {
	boundary := 0
	walk := itemWalk{data: prefix, limit: capacity.ItemsPerRead}
	for {
		next, ok := walk.take()
		if !ok || next.reason != "" {
			break
		}
		boundary = next.end
	}
	for _, segment := range result.File.Segments {
		end := segment.Offset + segment.Length
		if end <= uint64(len(prefix)) && int(end) > boundary {
			boundary = int(end)
		}
	}
	return boundary
}

// endsReadAtPoint reports whether the result states bytes that end the read at the input
// point whatever bytes follow: bytes that cannot be delimited, the first byte after the
// item that reaches items_per_read, or a failed read (P7 section 3.8).
func endsReadAtPoint(result ReadResult) bool {
	for _, finding := range result.File.Findings {
		switch {
		case finding.Code == FindingUndelimitableInput, finding.Code == FindingReadFailed,
			finding.Code == FindingExceedsCapacity && finding.Reason == ReasonItemCount:
			return true
		}
	}
	return false
}

// emptyStreamResult is the result at an input point before the first item boundary
// (P7 section 3.8, THE STREAM POINT): the second generation with no segment and no
// finding.
func emptyStreamResult(like ReadResult) ReadResult {
	like.File = FileResult{Tag: FileTagSecondGeneration, End: EndNoCommit, Visible: Visibility{Complete: true}}
	return like
}

// StreamReader reads a stream: it is given the bytes as they arrive and hands over the
// stream point of each item boundary, and of each input point at which bytes end the
// read (P7 section 3.8).
type StreamReader struct {
	data     []byte
	capacity ReadCapacity
	inputs   ReadInputs
	boundary int
	items    uint64
	ended    bool
}

// NewStreamReader returns a stream reader for the capacity and the inputs. The access of
// the capacity is set to forward.
func NewStreamReader(capacity ReadCapacity, inputs ReadInputs) *StreamReader {
	capacity.Access = AccessForward
	return &StreamReader{capacity: capacity, inputs: inputs}
}

// Write receives the next bytes of the stream and returns the stream points that they
// add, in order: one for each item boundary that they complete and, when the bytes after
// the last boundary end the read, one for the first input point at which they do. A
// stream point has the end false. The reader keeps its own copy of the bytes. Write
// returns ErrStreamEnded after a read has stopped or has ended at an input point, and
// the ReadStopped when a debit of the work budget stops the read.
func (r *StreamReader) Write(chunk []byte) ([]StreamPoint, *ReadStopped, error) {
	if r.ended {
		return nil, nil, ErrStreamEnded
	}
	r.data = append(r.data, chunk...)
	var points []StreamPoint
	emit := func(at int) (done bool, stop *ReadStopped, err error) {
		point, stop, err := StreamAt(r.data, at, false, r.capacity, r.inputs)
		if stop != nil || err != nil {
			r.ended = true
			return true, stop, err
		}
		points = append(points, point)
		return false, nil, nil
	}
	for {
		end, reason := itemEnd(r.data, r.boundary)
		if reason != "" {
			break
		}
		r.boundary, r.items = end, r.items+1
		if done, stop, err := emit(end); done {
			return points, stop, err
		}
		if r.items >= r.capacity.ItemsPerRead && end < len(r.data) {
			// The first byte after the item that reaches items_per_read ends the read.
			_, stop, err := emit(end + 1)
			r.ended = true
			return points, stop, err
		}
	}
	if r.boundary < len(r.data) && r.endsAt(len(r.data)) {
		// Bytes that cannot be delimited, or a failed read, end the read at the first input
		// point at which they do; the points before it state no more than the boundary.
		low, high := r.boundary+1, len(r.data)
		for low < high {
			if mid := low + (high-low)/2; r.endsAt(mid) {
				high = mid
			} else {
				low = mid + 1
			}
		}
		_, stop, err := emit(low)
		r.ended = true
		return points, stop, err
	}
	return points, nil, nil
}

// endsAt reports whether the bytes received up to the input point end the read.
func (r *StreamReader) endsAt(at int) bool {
	point, stop, err := StreamAt(r.data, at, false, r.capacity, r.inputs)
	return stop != nil || err != nil || endsReadAtPoint(point.Result)
}

// End declares the end of the input at the bytes received and returns the stream point
// that states what they are as a file. A point with the end true is no event of the
// stream: the reader continues to accept bytes after it unless the read ended.
func (r *StreamReader) End() (StreamPoint, *ReadStopped, error) {
	return StreamAt(r.data, len(r.data), true, r.capacity, r.inputs)
}
