// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// Resolution depends on the opener and immutable declaration at its physical
// offset. A sealed frame also binds the ciphertext, nonce, ordinal and index
// at its offset, and the actually resolved key.
type forwardResolutionSubject struct {
	opener      Digest
	declaration int
}

type forwardOpeningSubject struct {
	forwardResolutionSubject
	offset int
	key    [32]byte
}

type resolvedEntry struct {
	id     [32]byte
	result KeyResolution
	key    [32]byte
	held   bool
}

type openedBytes struct {
	plaintext []byte
	reason    FindingReason
}

type forwardSealingReceipts struct {
	resolutions map[forwardResolutionSubject]resolvedEntry
	openings    map[forwardOpeningSubject]openedBytes
}

type forwardSealingAttempt struct {
	receipts *forwardSealingReceipts
	offset   int
	pending  bool
}

func (a *forwardSealingAttempt) resolve(entry *keyEntry, opener Digest, keys sealKeys, work *wireSignatureBudget) KeyResolution {
	if saved := entry.forwardResolution; saved != nil {
		entry.forwardResolution = nil
		return saved.apply(entry)
	}
	if a == nil {
		return entry.resolve(opener, keys, work)
	}
	key := forwardResolutionSubject{opener, entry.declarationOffset}
	if stored, ok := a.receipts.resolutions[key]; ok {
		return stored.apply(entry)
	}
	result := entry.resolve(opener, keys, work)
	if a.pending && work.stopped == nil {
		if a.receipts.resolutions == nil {
			a.receipts.resolutions = make(map[forwardResolutionSubject]resolvedEntry)
		}
		a.receipts.resolutions[key] = resolvedEntry{entry.id, result, entry.key, entry.held}
	}
	return result
}

func (a *forwardSealingAttempt) open(entry *keyEntry, opener Digest, ciphertext, sv, associated []byte, work *wireSignatureBudget) ([]byte, FindingReason) {
	if a == nil {
		return openCommitted(entry.key, ciphertext, sv, associated, work)
	}
	key := forwardOpeningSubject{forwardResolutionSubject{opener, entry.declarationOffset}, a.offset, entry.key}
	if stored, ok := a.receipts.openings[key]; ok {
		return stored.plaintext, stored.reason
	}
	plaintext, reason := openCommitted(entry.key, ciphertext, sv, associated, work)
	if a.pending && work.stopped == nil {
		if a.receipts.openings == nil {
			a.receipts.openings = make(map[forwardOpeningSubject]openedBytes)
		}
		a.receipts.openings[key] = openedBytes{plaintext, reason}
	}
	return plaintext, reason
}

func (r resolvedEntry) apply(entry *keyEntry) KeyResolution {
	entry.key, entry.held, entry.resolved = r.key, r.held, true
	return r.result
}

// Once a declaration cannot be replayed it can survive only in the current
// segment's key table. Keep its prior resolution there until the first live
// use reports it. Plaintext belongs only to its replayable sealed frame.
func (s *forwardSealingReceipts) forgetBefore(offset int, opener *Digest, table *segmentKeyTable) {
	for subject := range s.openings {
		if subject.offset < offset {
			delete(s.openings, subject)
		}
	}
	for subject, saved := range s.resolutions {
		if subject.declaration >= offset {
			continue
		}
		if table != nil && opener != nil && subject.opener == *opener {
			// A view can install a later key ahead of the live table.
			if n, ok := table.byID[saved.id]; ok && n < uint64(len(table.entries)) {
				entry := &table.entries[n]
				if !entry.resolved && entry.declarationOffset == subject.declaration {
					entry.forwardResolution = &saved
				}
			}
		}
		delete(s.resolutions, subject)
	}
}
