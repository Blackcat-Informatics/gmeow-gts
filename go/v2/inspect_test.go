// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

func TestInspectOperation(t *testing.T) {
	read := func(name string) []byte {
		data, err := os.ReadFile("../../vectors/v2/P12/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	type expected struct {
		Descriptor, Runtime              string
		CodeAvailable                    bool `json:"code_available"`
		Code, Definition, Schema, Layout json.RawMessage
	}
	var corpus struct {
		Cases []struct {
			File               string `json:"input_file"`
			Release, Operation string
			Result             expected
		}
	}
	if err := json.Unmarshal(read("executables.json"), &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Cases) < 4 {
		t.Fatal("missing release cases")
	}
	for _, tc := range corpus.Cases {
		data := read(tc.File)
		t.Run(tc.File, func(t *testing.T) {
			req := InspectionRequest{Operation: tc.Operation, Limits: DefaultFrozenLimits(), Capacity: DefaultReadCapacity()}
			decodeKey(t, tc.Release, req.Release[:])
			req.Capacity.RegistryVersion = 3
			got, err := InspectOperation(t.Context(), data, req)
			if err != nil {
				t.Fatal(err)
			}
			want, d := tc.Result, got.Descriptor
			if got.Release != req.Release || hex.EncodeToString(got.Identifier[:]) != want.Descriptor || d.Runtime != want.Runtime || d.Operation != req.Operation || d.ABI != 1 {
				t.Fatalf("inventory %+v", got)
			}
			check := func(asset OperationAsset, pin json.RawMessage, available bool) {
				t.Helper()
				out, err := json.Marshal([]any{hex.EncodeToString(asset.Pin.Digest[:]), asset.Pin.Length})
				var buf bytes.Buffer
				if err != nil || json.Compact(&buf, pin) != nil || !bytes.Equal(out, buf.Bytes()) || asset.Available != available {
					t.Fatalf("asset %+v want %s available %v", asset, pin, available)
				}
			}
			check(d.Code, want.Code, want.CodeAvailable)
			check(d.Definition, want.Definition, true)
			check(d.Schema, want.Schema, true)
			check(d.Layout, want.Layout, true)
			req.Release[0] ^= 1
			if _, err = InspectOperation(t.Context(), data, req); err == nil {
				t.Fatal("accepted wrong commit")
			}
			req.Release[0] ^= 1
			req.Limits.References = got.Spent.References - 1
			var stop *FrozenCapacity
			if partial, err := InspectOperation(t.Context(), data, req); !errors.As(err, &stop) || partial.Descriptor.Operation != "" {
				t.Fatalf("partial result %+v %v", partial, err)
			}
		})
	}
}

func TestExecutableDelivery(t *testing.T) {
	data, err := os.ReadFile("../../vectors/v2/P12/wasm.gts")
	if err != nil {
		t.Fatal(err)
	}
	capacity := DefaultReadCapacity()
	capacity.RegistryVersion = 2
	legacy, _, err := ReadWhole(t.Context(), data, capacity, ReadInputs{})
	if err != nil {
		t.Fatal(err)
	}
	var position uint64
	for _, f := range legacy.File.Segments[0].Frames {
		if f.FrameType != nil && *f.FrameType == executableType {
			if f.Fold.Reason != OpaqueUnknownFrameType {
				t.Fatalf("legacy frame %+v", f)
			}
			position = f.Position
		}
	}
	if position == 0 {
		t.Fatal("missing executable")
	}
	capacity.RegistryVersion = 3
	capacity.Access = AccessForward
	reader, history, err := NewForwardReader(t.Context(), capacity, ReadInputs{})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := reader.Feed(data, history); err != nil || n != len(data) {
		t.Fatalf("feed %d %v", n, err)
	}
	point, err := reader.Point(true, history)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	for _, item := range point.Listing {
		if item.Position == position {
			count++
			if item.Kind != ArrivalFrame {
				t.Fatalf("unexpected descriptor arrival %+v", item)
			}
		}
	}
	if count != 1 || point.Result.File.Segments[0].Frames[position-1].Fold.Tag != FoldTagNotContent {
		t.Fatalf("frame arrivals %d", count)
	}
}

func TestDescriptorLocalConstraints(t *testing.T) {
	pin := FrozenPin{}.encoding()
	asset := encArray(encText("urn:asset"), pin)
	empty := encArray()
	zero := encUint(0)
	one := encUint(1)
	limits := encArray(zero, zero, zero, zero, zero)
	name := encText("value")
	parameter := encArray(name, encText("uint"), encText("one"), one)
	grant := encArray(one, zero, encUint(2))
	fields := [][]byte{encText("urn:operation"), asset, name, encText("unknown"), one, asset, pin, pin, empty, empty, empty, empty, empty, empty, limits}
	for _, tc := range []struct {
		index int
		value []byte
		why   Reason
	}{
		{4, zero, OutOfRange},
		{8, encArray(parameter, parameter), UnorderedOrRepeated},
		{9, encArray(encArray(name, encText("enum"), name, one)), ForbiddenCombination},
		{10, encArray(encText("aa"), encText("z")), UnorderedOrRepeated},
		{11, encArray(grant, encArray(one, one, one)), UnorderedOrRepeated},
		{12, encArray(grant, encArray(one, encUint(2), one)), ""},
		{13, encArray(encText("z"), encText("aa")), ""},
	} {
		previous := fields[tc.index]
		fields[tc.index] = tc.value
		var why Reason
		if _, failure := parseDescriptor(encArray(fields...), false); failure != nil {
			why = failure.reason
		}
		if why != tc.why {
			t.Fatalf("field %d got %s want %s", tc.index, why, tc.why)
		}
		fields[tc.index] = previous
	}
}
