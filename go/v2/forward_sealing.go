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
	if a == nil {
		return entry.resolve(opener, keys, work)
	}
	key := forwardResolutionSubject{opener, entry.declarationOffset}
	if stored, ok := a.receipts.resolutions[key]; ok {
		entry.key, entry.held, entry.resolved = stored.key, stored.held, true
		return stored.result
	}
	result := entry.resolve(opener, keys, work)
	if a.pending && work.stopped == nil {
		if a.receipts.resolutions == nil {
			a.receipts.resolutions = make(map[forwardResolutionSubject]resolvedEntry)
		}
		a.receipts.resolutions[key] = resolvedEntry{result, entry.key, entry.held}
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
