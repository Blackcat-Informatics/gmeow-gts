// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"context"

	"go.blackcatinformatics.ca/gts/nquads"
	"go.blackcatinformatics.ca/gts/reader"
)

// ReadFirstGeneration is the first-generation reader (S1) of this module, in the
// form that [ReadInputs.ReadFirstGeneration] takes. It reads data with the
// package reader and returns that reader's result in its own form (P9-3,
// P9-4): the deterministic CBOR array [nquads, diagnostics], where nquads is
// the text of the folded graph in N-Quads and each diagnostic is
// [code, detail, frame_index], the index being null when the diagnostic names
// no frame. No rule of the second generation applies. It returns ctx's error
// when ctx is done before the read begins.
func ReadFirstGeneration(ctx context.Context, data []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	graph := reader.Read(data, true, nil)
	out := appendHead(nil, 4, 2)
	out = appendText(out, nquads.ToNQuads(graph))
	out = appendHead(out, 4, uint64(len(graph.Diagnostics)))
	for _, diagnostic := range graph.Diagnostics {
		out = appendHead(out, 4, 3)
		out = appendText(out, diagnostic.Code)
		out = appendText(out, diagnostic.Detail)
		if diagnostic.FrameIndex == nil {
			out = append(out, 0xf6)
		} else {
			out = appendHead(out, 0, uint64(*diagnostic.FrameIndex))
		}
	}
	return out, nil
}
