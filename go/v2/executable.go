// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "bytes"

const executableType = 24

// OperationParameter describes a single ordered input or output.
type OperationParameter struct {
	Label, Type, Unit string
	Width             uint64
}

// OperationAsset names an asset and records whether the selected release
// supplies verified bytes of that exact name and length.
type OperationAsset struct {
	IRI       string
	Pin       FrozenPin
	Available bool
}

// OperationLimits are the five declared ceilings, before any host grant.
type OperationLimits struct {
	Instructions, MemoryBytes, HostCalls, OutputBytes, DirtyBytes uint64
}

// OperationDescriptor is an inert P12 declaration. No host permission,
// runtime support or execution result follows from the declaration.
type OperationDescriptor struct {
	Operation, Entry, Runtime        string
	ABI                              uint64
	Code, Definition, Schema, Layout OperationAsset
	Inputs, Outputs                  []OperationParameter
	Imports, Effects                 []string
	Reads, Writes                    []FrozenField
	Limits                           OperationLimits
}

type descriptorCursor struct{ *foldCursor }

func (c descriptorCursor) label(max int) string {
	s := c.text()
	c.check(len(s) > 0 && len(s) <= max, OutOfRange)
	return s
}

func (c descriptorCursor) asset(named bool) (a OperationAsset) {
	if named {
		c.record(2)
		a.IRI = c.label(4096)
	}
	c.record(2)
	c.record(2)
	c.uintBetween(1, 1, OutOfRange)
	copy(a.Pin.Digest[:], c.bytesOf(32))
	a.Pin.Length = c.uint()
	return a
}

func (c descriptorCursor) members() uint64 {
	n := c.list()
	c.check(n <= 1024, OutOfRange)
	if c.reason != "" {
		return 0
	}
	return n
}

func (c descriptorCursor) parameters() (out []OperationParameter) {
	seen := map[string]bool{}
	for range c.members() {
		c.record(4)
		name := c.label(255)
		c.check(!seen[name], UnorderedOrRepeated)
		seen[name] = true
		kind := c.label(255)
		c.check(kind == "uint" || kind == "int" || kind == "object" || kind == "bytes", ForbiddenCombination)
		unit := c.label(255)
		width := c.uintBetween(1, 65536, OutOfRange)
		switch kind {
		case "uint", "int":
			c.check(width == 1 || width == 2 || width == 4 || width == 8, OutOfRange)
		case "object":
			c.check(width == 32, OutOfRange)
		}
		if c.reason != "" {
			break
		}
		out = append(out, OperationParameter{name, kind, unit, width})
	}
	return out
}

func (c descriptorCursor) labels() (out []string) {
	var prev []byte
	for range c.members() {
		start := c.pos
		label := c.label(255)
		encoded := c.data[start:c.pos]
		c.check(bytes.Compare(prev, encoded) < 0, UnorderedOrRepeated)
		if c.reason != "" {
			break
		}
		prev = encoded
		out = append(out, label)
	}
	return out
}

func (c descriptorCursor) grants() (out []FrozenField) {
	var prev FrozenField
	for range c.members() {
		c.record(3)
		id, first := c.positive(), c.uint()
		c.check(id > prev.ID || id == prev.ID && first >= prev.First && first-prev.First >= prev.Count, UnorderedOrRepeated)
		prev = FrozenField{id, first, c.positive()}
		if c.reason != "" {
			break
		}
		out = append(out, prev)
	}
	return out
}

func parseDescriptor(data []byte) (OperationDescriptor, Reason) {
	d, failure := decodeDescriptor(data, uint64(len(data)))
	if failure != nil {
		return d, failure.reason
	}
	return d, ""
}

// decodeDescriptor reads the descriptor of a payload of size bytes from data, which
// holds the payload or its first bytes.
func decodeDescriptor(data []byte, size uint64) (OperationDescriptor, *contentFailure) {
	if size > 1<<20 {
		return OperationDescriptor{}, &contentFailure{reason: OutOfRange}
	}
	c := descriptorCursor{newPayloadCursor(data)}
	d := c.descriptor()
	return d, c.done()
}

// descriptor reads the fields of the single descriptor record in order (P12-9).
func (c descriptorCursor) descriptor() OperationDescriptor {
	c.record(15)
	d := OperationDescriptor{
		Operation: c.label(4096), Code: c.asset(true), Entry: c.label(255), Runtime: c.label(255), ABI: c.positive(),
		Definition: c.asset(true), Schema: c.asset(false), Layout: c.asset(false),
		Inputs: c.parameters(), Outputs: c.parameters(), Imports: c.labels(), Reads: c.grants(), Writes: c.grants(), Effects: c.labels(),
	}
	c.record(5)
	d.Limits = OperationLimits{c.uint(), c.uint(), c.uint(), c.uint(), c.uint()}
	return d
}

// checkP12Frame checks a state page or an executable frame whose payload has size
// bytes, of which payload holds all or the first (P12-4).
func checkP12Frame(kind uint64, content, payload []byte, size uint64, future bool) *contentFailure {
	if kind == statePageType {
		if reason := checkStatePage(content, size, future); reason != "" {
			return &contentFailure{reason: reason, unknown: reason == UnregisteredValue && future}
		}
		return nil
	}
	c := newFoldCursor(content)
	c.record(1)
	revision := c.positive()
	if c.reason == "" && future && revision > 1 {
		return &contentFailure{reason: UnregisteredValue, unknown: true}
	}
	c.check(revision == 1, OutOfRange)
	if failure := c.done(); failure != nil {
		return failure
	}
	_, failure := decodeDescriptor(payload, size)
	return failure
}
