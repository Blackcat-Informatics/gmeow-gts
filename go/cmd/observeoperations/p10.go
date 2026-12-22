// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package main

import (
	"context"
	"fmt"
	"slices"
	"strings"

	v2 "go.blackcatinformatics.ca/gts/v2"
)

// observeSnapshotLocator runs one case of the snapshot locator description with the
// access its fragment names ("N/whole" or "N/forward") and keeps the job's fields.
func observeSnapshotLocator(ctx context.Context, c *corpus, j job, fragment string) (map[string]any, error) {
	index, access, ok := strings.Cut(fragment, "/")
	if !ok {
		return nil, fmt.Errorf("unknown snapshot locator job %q", fragment)
	}
	label, err := caseLabel(c, v2.SnapshotLocatorDescription, index)
	if err != nil {
		return nil, err
	}
	observed, err := v2.ObserveSnapshotLocator(ctx, c.read, label, access)
	if err != nil {
		return nil, err
	}
	fields := make(map[string]any, len(j.Fields))
	for name, value := range observed {
		if slices.Contains(j.Fields, name) {
			fields[name] = value
		}
	}
	return fields, nil
}
