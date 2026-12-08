// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/hex"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

// resultDifference is the first field in which two typed records differ.
type resultDifference struct {
	// Path names the field as file.segments[0].frames[2].fold: the snake case of the
	// Go field names, which are the field names of P7 section 1.1, and the index of
	// every list element on the way.
	Path string
	// Want and Got render the two values at Path.
	Want, Got string
}

func (d resultDifference) String() string {
	return fmt.Sprintf("%s: want %s, got %s", d.Path, d.Want, d.Got)
}

// shape is the path without list indexes, the form in which paths are counted.
func (d resultDifference) shape() string { return indexPattern.ReplaceAllString(d.Path, "[]") }

var indexPattern = regexp.MustCompile(`\[\d+\]`)

// firstDifference compares two records field by field in the order of the record
// and returns the first field in which they differ, or nil when they are equal. A
// nil list equals an empty one. A list that is longer than its counterpart differs
// at the list, after its common prefix has matched.
func firstDifference(want, got any) *resultDifference {
	if d := diffValue(reflect.ValueOf(want), reflect.ValueOf(got), ""); d != nil {
		return d
	}
	return nil
}

func snake(name string) string {
	var out strings.Builder
	runes := []rune(name)
	for index, r := range runes {
		upper := unicode.IsUpper(r)
		if upper && index > 0 && (!unicode.IsUpper(runes[index-1]) ||
			(index+1 < len(runes) && unicode.IsLower(runes[index+1]))) {
			out.WriteByte('_')
		}
		out.WriteRune(unicode.ToLower(r))
	}
	return out.String()
}

func joinPath(path, field string) string {
	if path == "" {
		return field
	}
	return path + "." + field
}

func render(v reflect.Value) string {
	if !v.IsValid() {
		return "<invalid>"
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return "absent"
		}
		return "present(" + render(v.Elem()) + ")"
	case reflect.Array:
		if v.Type() == reflect.TypeFor[Digest]() {
			digest := v.Interface().(Digest)
			return hex.EncodeToString(digest[:6]) + "…"
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return fmt.Sprintf("bytes(%d)", v.Len())
		}
		parts := make([]string, v.Len())
		for index := range parts {
			parts[index] = render(v.Index(index))
		}
		return "[" + strings.Join(parts, " ") + "]"
	case reflect.Struct:
		parts := make([]string, 0, v.NumField())
		for index := range v.NumField() {
			parts = append(parts, snake(v.Type().Field(index).Name)+"="+render(v.Field(index)))
		}
		return "{" + strings.Join(parts, " ") + "}"
	}
	if v.CanInterface() {
		return fmt.Sprintf("%v", v.Interface())
	}
	return v.String()
}

func diffValue(want, got reflect.Value, path string) *resultDifference {
	switch want.Kind() {
	case reflect.Struct:
		for index := range want.NumField() {
			field := joinPath(path, snake(want.Type().Field(index).Name))
			if d := diffValue(want.Field(index), got.Field(index), field); d != nil {
				return d
			}
		}
		return nil
	case reflect.Pointer:
		if want.IsNil() || got.IsNil() {
			if want.IsNil() != got.IsNil() {
				return &resultDifference{path, render(want), render(got)}
			}
			return nil
		}
		return diffValue(want.Elem(), got.Elem(), path)
	case reflect.Slice:
		if want.Type().Elem().Kind() == reflect.Uint8 {
			if string(want.Bytes()) != string(got.Bytes()) {
				return &resultDifference{path, render(want), render(got)}
			}
			return nil
		}
		for index := range min(want.Len(), got.Len()) {
			if d := diffValue(want.Index(index), got.Index(index), fmt.Sprintf("%s[%d]", path, index)); d != nil {
				return d
			}
		}
		if want.Len() != got.Len() {
			return &resultDifference{path, fmt.Sprintf("%d elements %s", want.Len(), render(want)),
				fmt.Sprintf("%d elements %s", got.Len(), render(got))}
		}
		return nil
	case reflect.Array:
		for index := range want.Len() {
			if want.Index(index).Interface() != got.Index(index).Interface() {
				return &resultDifference{path, render(want), render(got)}
			}
		}
		return nil
	}
	if want.Interface() != got.Interface() {
		return &resultDifference{path, render(want), render(got)}
	}
	return nil
}

// TestFirstDifferenceNamesTheField holds the diff helper that the corpus harness
// prints: the path of the first differing field in the order of the record, with a
// nil list equal to an empty one.
func TestFirstDifferenceNamesTheField(t *testing.T) {
	frame := func(fold uint64) FrameResult {
		return FrameResult{FrameType: uintPointer(3), Fold: FoldRecord{Tag: fold}}
	}
	record := func(frames ...FrameResult) ReadResult {
		return ReadResult{File: FileResult{Tag: FileTagSecondGeneration, Segments: []SegmentResult{{Frames: frames}}}}
	}
	if d := firstDifference(record(), ReadResult{File: FileResult{Tag: FileTagSecondGeneration, Segments: []SegmentResult{{Frames: []FrameResult{}}}}}); d != nil {
		t.Fatalf("a nil list and an empty list differ: %v", d)
	}
	d := firstDifference(record(frame(1), frame(1), frame(3)), record(frame(1), frame(1), frame(1)))
	if d == nil || d.Path != "file.segments[0].frames[2].fold.tag" || d.shape() != "file.segments[].frames[].fold.tag" {
		t.Fatalf("difference %v", d)
	}
}
