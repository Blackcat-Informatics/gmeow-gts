// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"maps"
	"slices"
)

// The prefix read can observe the current segment's dictionary. Keep its
// append cursors by value and reverse only writes into pre-existing maps or
// the final dictionary range. The physical reader resumes unchanged. Work
// debits and results of real cryptographic operations survive the projection.
type forwardJournal []func()

func (j *forwardJournal) save(undo func()) { *j = append(*j, undo) }

func saveMapEntry[K comparable, V any](j *forwardJournal, table map[K]V, key K) {
	old, existed := table[key]
	j.save(func() {
		if existed {
			table[key] = old
		} else {
			delete(table, key)
		}
	})
}

func cloneForwardItem(item Item) Item {
	item.Frame = cloneOption(item.Frame)
	return item
}

func clonePending(p *pendingLink) *pendingLink {
	if p == nil {
		return nil
	}
	n := *p
	n.fields = cloneOption(p.fields)
	if p.item.Frame != nil {
		n.item.Frame = &n.fields.Frame
	}
	return &n
}

// undo restores the shared content in the reverse order of the writes.
func (j *forwardJournal) undo() {
	for i := len(*j) - 1; i >= 0; i-- {
		(*j)[i]()
	}
	*j = nil
}

func (r *ForwardReader) prefixFork(terminal bool) (*ForwardReader, *forwardJournal) {
	view := *r
	view.view, view.decisionLog, view.accepted = nil, nil, 0
	var journal forwardJournal
	view.segment = cloneOption(r.segment)
	seg := view.segment
	seg.progress = cloneOption(seg.progress)
	seg.links.pending = clonePending(seg.links.pending)
	if k := seg.decisions.keys; k != nil {
		saved := *k
		saved.item = cloneForwardItem(k.item)
		seg.decisions.keys = &saved
	}
	view.previous = cloneOption(r.previous)
	view.parity = r.parity.clone()
	view.stream = r.stream.clone()
	view.beforePrevious = cloneOption(r.beforePrevious)

	content := &seg.decisions.content
	actual := content.crypto
	// A caller may continue after requesting the result of a declared end.
	// The terminal branch starts at the live debit and may reuse its receipts,
	// but any additional work or refusal belongs only to this projection.
	if terminal {
		actual = cloneOption(actual)
		actual.work = cloneOption(actual.work)
		actual.receipts = maps.Clone(actual.receipts)
		if saved := actual.sealingReceipts; saved != nil {
			actual.sealingReceipts = &forwardSealingReceipts{
				resolutions: maps.Clone(saved.resolutions), openings: maps.Clone(saved.openings),
			}
		}
	}
	if actual.receipts == nil {
		actual.receipts = make(map[forwardSignatureSubject][]SignatureResult)
	}
	if actual.sealingReceipts == nil {
		actual.sealingReceipts = &forwardSealingReceipts{}
	}
	content.crypto = cloneOption(actual)
	crypto := content.crypto
	crypto.projection, crypto.retained = &journal, false
	if crypto.table != nil {
		table := *crypto.table
		table.projection, table.private = &journal, false
		table.uses = &keyUseTable{below: table.uses}
		crypto.table = &table
	}

	content.graph.projection = &journal
	if dict := content.graph.dictionary; dict != nil {
		d := *dict
		// appendEntry can grow the last existing range in place.
		if n := len(d.ranges); n != 0 {
			last := &d.ranges[n-1]
			old := *last
			journal.save(func() { *last = old })
		}
		pool := *d.pool
		existing := len(pool.terms)
		journal.save(func() {
			for _, added := range pool.terms[existing:] {
				delete(pool.ids, added)
			}
		})
		d.pool = &pool
		content.graph.dictionary = &d
	}
	if formed := content.formed; formed != nil {
		content.formed = cloneOption(formed)
		content.formed.scope = cloneOption(formed.scope)
	}
	fold := &content.fold
	if fold.segment != nil {
		fold.segment = cloneOption(fold.segment)
		fold.segment.scope = cloneOption(fold.segment.scope)
		fold.build = cloneOption(fold.build)
		fold.build.work = crypto.work
		graph := *fold.graph
		graph.projection = &journal
		graph.previous = maps.Clone(graph.previous)
		graph.budget = content.formed
		fold.graph = &graph
		// The store is an append cursor over the ordinary frames and their
		// indexes. The live reader and each later projection admit a held
		// index again, so this one advances its own cursor.
		if fold.strings != nil {
			fold.strings = cloneOption(fold.strings)
			content.stores = slices.Clone(content.stores)
			content.stores[len(content.stores)-1] = fold.strings
		}
	}
	return &view, &journal
}
