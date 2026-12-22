// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"testing"
)

// stateRecord encodes nested lists of uint64, string and byte string fields.
func stateRecord(t *testing.T, value any) []byte {
	t.Helper()
	switch value := value.(type) {
	case int:
		return appendUint(nil, uint64(value))
	case uint64:
		return appendUint(nil, value)
	case string:
		return append(appendHead(nil, 3, uint64(len(value))), value...)
	case []byte:
		return appendByteString(nil, value)
	case []any:
		out := appendHead(nil, 4, uint64(len(value)))
		for _, item := range value {
			out = append(out, stateRecord(t, item)...)
		}
		return out
	}
	t.Fatalf("no encoding for %T", value)
	return nil
}

func stateColumns(count int) (schema, layout []any) {
	bound := func(n uint64) any { return []any{2, binary.LittleEndian.AppendUint64(nil, n)} }
	for id := 1; id <= count; id++ {
		schema = append(schema, []any{id, "exposure", "min", "uint", 32, bound(0), bound(65535), []any{1}})
		layout = append(layout, []any{id, 16 * (id - 1), 16, 32, []any{1}})
	}
	return schema, layout
}

func TestStateLayoutOverflow(t *testing.T) {
	top := uint64(math.MaxUint64)
	for _, tc := range []struct {
		name   string
		second []any
		want   string
	}{
		{"crate", []any{2, 16, 16, 32, []any{1}}, "verified"},
		{"stride", []any{2, 16, 16, top, []any{1}}, "overflow"},
		{"start", []any{2, top, 16, 32, []any{1}}, "overflow"},
		{"last bit", []any{2, top - 14 - 31*16, 16, 16, []any{1}}, "overflow"},
		{"top of the range", []any{2, top - 15 - 31*16, 16, 16, []any{1}}, "verified"},
		{"presence", []any{2, 16, 16, 32, []any{2, top}}, "overflow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			schema, layout := stateColumns(2)
			layout[1] = tc.second
			view := newFrozenView(FrozenRequest{Limits: DefaultFrozenLimits()})
			if _, got := view.decodeFields(stateRecord(t, schema), stateRecord(t, layout)); got != tc.want || view.stop != nil {
				t.Fatalf("status %q, stop %v", got, view.stop)
			}
		})
	}
}

func TestStateDictionaryHasNoCountOfItsOwn(t *testing.T) {
	var entries []any
	for code := range 1025 {
		entries = append(entries, []any{code, fmt.Sprint("label ", code)})
	}
	dictionary := stateRecord(t, entries)
	pin := FrozenPin{unitName(dictionary), uint64(len(dictionary))}
	schema, layout := stateColumns(1)
	field := schema[0].([]any)
	field[3], field[7] = "enum", []any{2, []any{[]any{1, pin.Digest[:]}, pin.Length}}
	view := newFrozenView(FrozenRequest{Limits: DefaultFrozenLimits()})
	view.assets[pin], view.names[pin.Digest] = frozenAsset{data: dictionary, release: true}, true
	fields, got := view.decodeFields(stateRecord(t, schema), stateRecord(t, layout))
	if got != "verified" || view.stop != nil || len(fields[0].codes) != len(entries) {
		t.Fatalf("status %q, stop %v", got, view.stop)
	}
}

func TestStateCloneRefusesAPageAboveTheCeiling(t *testing.T) {
	pin := []any{[]any{1, make([]byte, 32)}, 0}
	definition := stateRecord(t, []any{
		"gts2 state", 1, make([]byte, 32), 0, pin, pin, pin, []any{65537},
		[]any{"private", []any{2, make([]byte, 32)}}, []any{1},
	})
	_, _, err := CheckHandoffClone(definition, Digest{1}, StatePredecessor{}, &StateKey{}, &StateKey{}, nil, nil, DefaultHandoffLimits())
	var refusal *FrozenCapacity
	if !errors.As(err, &refusal) || refusal.Resource != "page_bytes" || refusal.Requested != 65537 {
		t.Fatalf("refusal %v", err)
	}
}
