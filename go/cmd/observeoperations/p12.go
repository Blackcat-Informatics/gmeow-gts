// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	v2 "go.blackcatinformatics.ca/gts/v2"
)

// observeHandoff runs the handoff pair (fragment "pair") or one of its controls
// (fragment "controls/N").
func observeHandoff(ctx context.Context, c *corpus, _ job, fragment string) (map[string]any, error) {
	label := ""
	if fragment != "pair" {
		index, ok := strings.CutPrefix(fragment, "controls/")
		n, err := strconv.Atoi(index)
		if !ok || err != nil {
			return nil, fmt.Errorf("unknown handoff job %q", fragment)
		}
		raw, err := c.read(v2.HandoffPairDescription)
		if err != nil {
			return nil, err
		}
		var doc struct{ Controls []struct{ Label string } }
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		if n < 0 || n >= len(doc.Controls) {
			return nil, fmt.Errorf("handoff job %q names no control", fragment)
		}
		label = doc.Controls[n].Label
	}
	result, err := v2.ObserveHandoffPair(ctx, c.read, label)
	if err != nil {
		return nil, err
	}
	return map[string]any{"result": result}, nil
}
