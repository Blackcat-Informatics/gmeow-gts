// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"encoding/binary"
	"math"
	"math/bits"
	"slices"
)

func (v *frozenView) image(manifest frozenAsset) string {
	m := v.cursor(manifest.data)
	m.record(12)
	m.check(m.text() == "gts2 frozen state" && m.uint() == 1, WrongType)
	var s FrozenSubject
	s.Release = m.digest()
	s.Definition = m.pin()
	s.Instance = m.digest()
	s.Epoch = m.uint()
	s.Schema = m.pin()
	s.Layout = m.pin()
	s.Generation = m.uint()
	s.Image = m.pin()
	s.Manifest = v.req.Subject.Manifest
	graph := m.option(m.skipRecord)
	projection := m.option(func() { m.digest() })
	if m.end() != "" || s != v.req.Subject || projection && !graph {
		return "invalid"
	}
	if graph || projection {
		v.block("unsupported")
		return "unsupported"
	}
	definition, dok := v.asset(s.Definition, true)
	schema, sok := v.asset(s.Schema, true)
	layout, lok := v.asset(s.Layout, true)
	image, iok := v.asset(s.Image, false)
	if !dok || !sok || !lok || !iok {
		return v.complete
	}
	if image.offset >= manifest.offset {
		return "invalid"
	}
	d := v.cursor(definition.data)
	d.record(10)
	d.check(d.text() == "gts2 state" && d.uint() == 1 && d.digest() == s.Instance && d.uint() == s.Epoch && d.pin() == s.Schema && d.pin() == s.Layout, WrongType)
	initial := d.pin()
	if s.Generation == 0 && initial != s.Image {
		return "invalid"
	}
	first, ok := v.asset(initial, true)
	if !ok {
		return v.complete
	}
	n := d.bounded(4096)
	if n == 0 || !v.debit("pages", &v.report.Spent.Pages, v.req.Limits.Pages, n) {
		return "invalid"
	}
	var ends []uint64
	var extent uint64
	for range n {
		size := d.positive()
		if !v.count("page_bytes", size, 65536) {
			return "capacity"
		}
		extent += size
		ends = append(ends, extent*8)
	}
	if d.reason != "" || extent != initial.Length || extent != s.Image.Length {
		return "invalid"
	}
	d.record(2)
	if d.label(255) != "clear" {
		v.block("unsupported")
		return "unsupported"
	}
	if d.option(d.skipRecord) {
		return "invalid"
	}
	migration := d.option(d.skipRecord)
	if d.end() != "" || migration != (s.Epoch > 0) {
		return "invalid"
	}
	if migration {
		v.block("unsupported")
		return "unsupported"
	}
	fields, status := v.decodeFields(schema.data, layout.data)
	if status == "overflow" {
		return "invalid"
	}
	if status != "verified" {
		return status
	}
	if !v.validImage(first.data, fields, ends) || s.Image != initial && !v.validImage(image.data, fields, ends) {
		return "invalid"
	}
	return "verified"
}

type frozenColumn struct {
	id, count, first, width, stride, presence, min, max uint64
	kind                                                string
	optional                                            bool
	codes                                               map[uint64]bool
}

// overflows reports whether the last value bit or the last presence bit leaves
// the unsigned 64-bit range (P12 section 1).
func (f *frozenColumn) overflows() bool {
	high, span := bits.Mul64(f.count-1, f.stride)
	base, carry := bits.Add64(f.first, span, 0)
	_, last := bits.Add64(base, f.width-1, 0)
	var presence uint64
	if f.optional {
		_, presence = bits.Add64(f.presence, f.count-1, 0)
	}
	return high|carry|last|presence != 0
}

func (c *frozenCursor) bound() (uint64, bool) {
	var n uint64
	ok := c.option(func() {
		if data := c.bytesOf(8); len(data) == 8 {
			n = binary.LittleEndian.Uint64(data)
		}
	})
	return n, ok
}

// decodeFields reads the columns of a schema and its layout. The status is
// "verified", "overflow" for layout arithmetic outside 64 unsigned bits, the
// status of a dictionary that is not available, or "invalid".
func (v *frozenView) decodeFields(schema, layout []byte) ([]frozenColumn, string) {
	sc, lc := v.cursor(schema), v.cursor(layout)
	n := sc.bounded(4096)
	if n == 0 || lc.bounded(4096) != n || !v.debit("fields", &v.report.Spent.Fields, v.req.Limits.Fields, n) {
		return nil, "invalid"
	}
	var prior uint64
	var fields []frozenColumn
	for range n {
		sc.record(8)
		id := sc.positive()
		sc.label(255)
		sc.label(255)
		f := frozenColumn{id: id, kind: sc.label(255), count: sc.positive()}
		low, hasLow := sc.bound()
		high, hasHigh := sc.bound()
		f.min, f.max = low, high
		var dictionary FrozenPin
		hasDict := sc.option(func() { dictionary = sc.pin() })
		lc.record(5)
		lc.check(lc.uint() == id, WrongType)
		f.first = lc.uint()
		f.width = lc.positive()
		f.stride = lc.positive()
		f.optional = lc.option(func() { f.presence = lc.uint() })
		if sc.reason != "" || lc.reason != "" || id <= prior || f.stride < f.width || hasDict != (f.kind == "enum") {
			return nil, "invalid"
		}
		switch f.kind {
		case "uint", "int", "enum":
			if !hasLow || !hasHigh || f.width > 64 {
				return nil, "invalid"
			}
			if f.kind == "int" {
				maxSigned := int64(uint64(1)<<(f.width-1) - 1)
				if int64(low) > int64(high) || int64(low) < -maxSigned-1 || int64(high) > maxSigned {
					return nil, "invalid"
				}
			} else if low > high || high > math.MaxUint64>>(64-f.width) {
				return nil, "invalid"
			}
			if hasDict {
				a, ok := v.asset(dictionary, true)
				if !ok {
					return nil, v.complete
				}
				dc := v.cursor(a.data)
				f.codes = map[uint64]bool{}
				labels := map[string]bool{}
				var last uint64
				for k := range dc.bounded(1024) {
					dc.record(2)
					code := dc.uint()
					name := dc.label(255)
					if code < low || code > high || k > 0 && code <= last || labels[name] {
						return nil, "invalid"
					}
					f.codes[code] = true
					labels[name] = true
					last = code
				}
				if dc.end() != "" || len(f.codes) == 0 {
					return nil, "invalid"
				}
			}
		case "bytes", "object":
			if hasLow || hasHigh || f.width > 65536*8 || f.first%8 != 0 || f.width%8 != 0 || f.count > 1 && f.stride%8 != 0 || f.kind == "object" && f.width != 256 {
				return nil, "invalid"
			}
		default:
			return nil, "invalid"
		}
		if f.overflows() {
			return nil, "overflow"
		}
		prior = id
		v.fields[id] = f.count
		fields = append(fields, f)
	}
	if sc.end() != "" || lc.end() != "" {
		return nil, "invalid"
	}
	return fields, "verified"
}

func (v *frozenView) validImage(data []byte, fields []frozenColumn, ends []uint64) bool {
	occupied := make([]byte, len(data))
	extent := uint64(len(data)) * 8
	mark := func(bit uint64) bool {
		mask := byte(1 << (bit % 8))
		if occupied[bit/8]&mask != 0 {
			return false
		}
		occupied[bit/8] |= mask
		return true
	}
	for _, f := range fields {
		if f.first >= extent || f.width > extent-f.first || f.count-1 > (extent-f.first-f.width)/f.stride || f.optional && (f.presence >= extent || f.count > extent-f.presence) {
			return false
		}
		if !v.debit("elements", &v.report.Spent.Elements, v.req.Limits.Elements, f.count) {
			return false
		}
		for i := range f.count {
			start := f.first + i*f.stride
			page, _ := slices.BinarySearch(ends, start+1)
			if start+f.width > ends[page] {
				return false
			}
			present := true
			if f.optional {
				bit := f.presence + i
				if !mark(bit) {
					return false
				}
				present = data[bit/8]&(1<<(bit%8)) != 0
			}
			var value uint64
			for j := range f.width {
				bit := start + j
				if !mark(bit) {
					return false
				}
				if data[bit/8]&(1<<(bit%8)) != 0 {
					if !present {
						return false
					}
					value |= 1 << j
				}
			}
			if !present {
				continue
			}
			switch f.kind {
			case "int":
				signed := int64(value<<(64-f.width)) >> (64 - f.width)
				if signed < int64(f.min) || signed > int64(f.max) {
					return false
				}
			case "uint", "enum":
				if value < f.min || value > f.max || f.codes != nil && !f.codes[value] {
					return false
				}
			case "object":
				digest := Digest(data[start/8 : start/8+32])
				if !v.names[digest] {
					return false
				}
				pin, ok := v.releasePins[digest]
				if !ok {
					return false
				}
				if _, ok := v.asset(pin, true); !ok {
					return false
				}
			}
		}
	}
	for i, b := range data {
		if b & ^occupied[i] != 0 {
			return false
		}
	}
	return true
}
