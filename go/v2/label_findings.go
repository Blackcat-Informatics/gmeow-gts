// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// unframedFindings are the findings of the content phase of segment index whose position
// is not that of a frame: the header, an offsets item, the locator or the place after the
// last item. They stand in the findings of the segment (P7 section 1.4;
// python/src/gts/v2/findings.py, `segment_findings`), as the first difference of a
// canonical claim does when it names such an item.
func (b *resultBuild) unframedFindings(index int) []Finding {
	items := b.wire.Segments[index].Items
	var out []Finding
	for _, found := range b.content().findings {
		if found.segment != index || found.Position == nil {
			continue
		}
		position := int(*found.Position)
		if position >= len(items) || items[position].Frame == nil {
			out = append(out, found.Finding)
		}
	}
	return out
}
