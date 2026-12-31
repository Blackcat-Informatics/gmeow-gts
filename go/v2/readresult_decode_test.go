// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
)

// recordedReadResult is the read_result of the one case of the vector
// P1/header-length-six.
func recordedReadResult(t *testing.T) []byte {
	t.Helper()
	text, err := os.ReadFile("../../vectors/v2/P1/header-length-six.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Cases []struct {
			ReadResult string `json:"read_result"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(text, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Cases) != 1 {
		t.Fatalf("%d cases, want 1", len(vector.Cases))
	}
	data, err := hex.DecodeString(vector.Cases[0].ReadResult)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("the case records no read_result")
	}
	return data
}

func TestDecodeReadResultReencodesTheRecordedBytes(t *testing.T) {
	data := recordedReadResult(t)
	result, err := DecodeReadResult(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := result.Encode(); !bytes.Equal(got, data) {
		t.Fatalf("re-encoded %x, want %x", got, data)
	}
}

func TestDecodeReadResultRefusesTruncatedAndTrailingBytes(t *testing.T) {
	data := recordedReadResult(t)
	refused := func(name string, input []byte) {
		t.Helper()
		result, err := DecodeReadResult(input)
		if !errors.Is(err, ErrReadResult) {
			t.Fatalf("%s: error %v, want %v", name, err, ErrReadResult)
		}
		if !reflect.DeepEqual(result, ReadResult{}) {
			t.Fatalf("%s: a refused input gave %+v", name, result)
		}
	}
	for length := range len(data) {
		refused("truncated", data[:length])
	}
	refused("trailing byte", append(bytes.Clone(data), 0))
}
