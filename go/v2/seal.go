// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"math/bits"
)

const (
	suppressType = 7
	keysType     = 17
	sealedType   = 18

	// sealingCipher is aes256_gcm_siv, the one sealing cipher of registry
	// version 2 (P8 section 3.2).
	sealingCipher = 1
	// maxKeyContext is max_key_context (P8 section 7.1).
	maxKeyContext = 64
	// sealedMembersInner is the highest sealed_inner_type of registry version 2.
	sealedMembersInner = 10
	// maxSealedPlaintext is max_sealed_plaintext (P8 section 7.1).
	maxSealedPlaintext = 1 << 27
	// maxFailedOpenings is max_failed_openings (P8 section 7.1).
	maxFailedOpenings = 1 << 10
	gcmSIVTagLength   = 16
)

// SegmentKey is an entry of the segment_keys list of a sealing input (P8
// section 4.4): the key identifier a key entry names and its segment key.
type SegmentKey struct {
	KeyID [32]byte
	Key   [32]byte
}

// SealingInput is the reader's key input for sealing (P8 section 4.4), reduced
// to its segment_keys. Recipient keys, which unwrap a segment key from a
// recipient entry (P8 section 9), are not supported: a key entry is resolved
// only by SegmentKeys, and a sealed frame under an entry that SegmentKeys does
// not list stays unopened, as for a reader that holds no key for it.
type SealingInput struct {
	SegmentKeys []SegmentKey
}

// Validate applies the first rule of P8 section 4.4: no two entries of
// SegmentKeys have one key identifier. It returns an error that names the
// zero-based index of the first entry that repeats an earlier one.
func (in SealingInput) Validate() error {
	_, refused := in.segmentKeyIndex()
	if refused != nil {
		return refused
	}
	return nil
}

// SealingInputRefused reports the first duplicate direct key at its caller index.
type SealingInputRefused struct{ Index int }

func (e *SealingInputRefused) Error() string {
	return fmt.Sprintf("sealing input refused: duplicate_segment_key at index %d", e.Index)
}

func (in SealingInput) segmentKeyIndex() (map[[32]byte][32]byte, *SealingInputRefused) {
	if len(in.SegmentKeys) == 0 {
		return nil, nil
	}
	keys := make(map[[32]byte][32]byte, len(in.SegmentKeys))
	for i, entry := range in.SegmentKeys {
		if _, exists := keys[entry.KeyID]; exists {
			return nil, &SealingInputRefused{Index: i}
		}
		keys[entry.KeyID] = entry.Key
	}
	return keys, nil
}

// keyEntry is an entry of the key table of a segment (P8 section 4.3).
type keyEntry struct {
	id      [32]byte
	cipher  uint64
	context []byte
}

// sealedFields reads the envelope fields of a sealed frame that name its place
// (P8 section 6.1): key_index, ordinal and sv.
func sealedFields(content []byte) (keyIndex, ordinal uint64, sv []byte, ok bool) {
	fields, reason := array(content, 3)
	if reason != "" {
		return 0, 0, nil, false
	}
	var first, second, third Reason
	keyIndex, first = uintValue(fields.next())
	ordinal, second = uintValue(fields.next())
	sv, third = byteValue(fields.next(), 32)
	return keyIndex, ordinal, sv, first == "" && second == "" && third == ""
}

// sealedKeyIndex is the key index of a sealed frame, judged on its envelope
// alone.
func sealedKeyIndex(item Item) (uint64, bool) {
	frame := item.Frame
	if frame == nil || frame.Type != sealedType {
		return 0, false
	}
	keyIndex, _, _, ok := sealedFields(frame.Content)
	return keyIndex, ok
}

// keysEntry judges the keys frame at item index i against P8 sections 4.2 and
// 4.3 and returns the key entry it adds to table, or false when the frame is
// not applied. The recipient entries of the frame are grammar-checked and not
// tried (SealingInput holds no recipient keys).
func (s Segment) keysEntry(i int, table []keyEntry) (keyEntry, bool) {
	frame := s.Items[i].Frame
	if frame.Critical || frame.Transparent || frame.Malformed != "" || !frame.storedPlain ||
		(frame.Link != Linked && frame.Link != Healed) || frame.Payload.State != Verified {
		return keyEntry{}, false
	}
	counts, reason := array(frame.Content, 2)
	if reason != "" {
		return keyEntry{}, false
	}
	entryCount, first := uintValue(counts.next())
	recipientCount, second := uintValue(counts.next())
	if first != "" || second != "" || entryCount+recipientCount < 1 || entryCount+recipientCount < entryCount {
		return keyEntry{}, false
	}
	decoded := frame.Payload.Decoded
	if end, reason := itemEnd(decoded, 0); reason != "" || end != len(decoded) {
		return keyEntry{}, false
	}
	payload, reason := array(decoded, 2)
	if reason != "" {
		return keyEntry{}, false
	}
	entries, recipients := payload.next(), payload.next()
	entryHead, first := typedHead(entries, 4)
	recipientHead, second := typedHead(recipients, 4)
	if first != "" || second != "" || entryHead.value != entryCount || recipientHead.value != recipientCount {
		return keyEntry{}, false
	}
	// The layout of P8-58 and P8-61: exactly one key entry.
	if entryCount != 1 {
		return keyEntry{}, false
	}
	entryList := itemValues{remaining: entries[entryHead.end:]}
	entry, ok := s.keyEntryOf(entryList.next())
	if !ok {
		return keyEntry{}, false
	}
	list := itemValues{remaining: recipients[recipientHead.end:]}
	for range recipientCount {
		if !recipientEntryWellFormed(list.next()) {
			return keyEntry{}, false
		}
	}
	for _, existing := range table {
		if existing.id == entry.id {
			return keyEntry{}, false
		}
	}
	return entry, s.layoutHolds(i, uint64(len(table)))
}

func (s Segment) keyEntryOf(item []byte) (keyEntry, bool) {
	fields, reason := array(item, 3)
	if reason != "" {
		return keyEntry{}, false
	}
	id, first := byteValue(fields.next(), 32)
	cipher, second := uintValue(fields.next())
	context, third := byteValue(fields.next(), -1)
	if first != "" || second != "" || third != "" || len(context) > maxKeyContext ||
		(s.Opener.Registry <= 2 && cipher != sealingCipher) {
		return keyEntry{}, false
	}
	entry := keyEntry{cipher: cipher, context: context}
	copy(entry.id[:], id)
	return entry, true
}

// recipientEntryWellFormed checks the typed grammar of a recipient_entry (P8
// section 4.2).
func recipientEntryWellFormed(item []byte) bool {
	fields, reason := array(item, 5)
	if reason != "" {
		return false
	}
	_, first := uintValue(fields.next())
	_, second := byteValue(fields.next(), 32)
	_, third := byteValue(fields.next(), 32)
	_, fourth := byteValue(fields.next(), -1)
	_, fifth := byteValue(fields.next(), -1)
	return first == "" && second == "" && third == "" && fourth == "" && fifth == ""
}

// layoutHolds judges P8-61 for the keys frame at index i whose entry takes key
// index n: the next item that is not a transparent frame is a sealed frame with
// key_index n, and no earlier sealed frame has it.
func (s Segment) layoutHolds(i int, n uint64) bool {
	next := i + 1
	for next < len(s.Items) && s.Items[next].Frame != nil && s.Items[next].Frame.Transparent {
		next++
	}
	if next == len(s.Items) {
		return false
	}
	if index, ok := sealedKeyIndex(s.Items[next]); !ok || index != n {
		return false
	}
	for _, earlier := range s.Items[:i] {
		if index, ok := sealedKeyIndex(earlier); ok && index == n {
			return false
		}
	}
	return true
}

// keySchedule derives K_aead and K_commit from a segment key (P8 section 5).
func keySchedule(segmentKey [32]byte) (aead, commit []byte) {
	extract := hmac.New(sha256.New, make([]byte, 32))
	extract.Write(segmentKey[:])
	prk := extract.Sum(nil)
	expand := func(info []byte) []byte {
		mac := hmac.New(sha256.New, prk)
		mac.Write(info)
		mac.Write([]byte{1})
		return mac.Sum(nil)
	}
	return expand([]byte{0x82, 1, 1}), expand([]byte{0x82, 1, 2})
}

// padme is the padded length of n bytes (P8 section 6.5).
func padme(n uint64) uint64 {
	if n < 2 {
		return n
	}
	e := uint(bits.Len64(n) - 1)
	z := e - uint(bits.Len(e))
	return (n + 1<<z - 1) >> z << z
}

// sealedInner is the decoded inner record of a sealed frame (P8 section 6.6).
type sealedInner struct {
	innerType     uint64
	content       []byte
	decodedLength uint64
	payloadDigest []byte
	storageTag    uint64
	codec         uint64
	payload       []byte
}

// parseInner decodes the inner record that starts the padded plaintext of a
// sealed frame and judges the padding after it (P8-31, P8-32 and step 8 of
// section 7.2).
func parseInner(plaintext []byte, depthLimit int, newer bool) (sealedInner, bool) {
	var inner sealedInner
	end, reason := itemEndWithin(plaintext, 0, depthLimit)
	if reason != "" {
		return inner, false
	}
	item, padding := plaintext[:end], plaintext[end:]
	if uint64(len(padding)) != padme(uint64(end))-uint64(end) || bytes.Count(padding, []byte{0}) != len(padding) {
		return inner, false
	}
	fields, reason := array(item, 6)
	if reason != "" {
		return inner, false
	}
	var first, second, third, fourth, fifth Reason
	inner.innerType, first = uintValue(fields.next())
	inner.content = fields.next()
	inner.decodedLength, second = uintValue(fields.next())
	inner.payloadDigest, third = byteValue(fields.next(), 32)
	storage := fields.next()
	inner.payload, fourth = byteValue(fields.next(), -1)
	head, fifth := typedHead(storage, 4)
	if firstReason(first, second, third, fourth, fifth) != "" || inner.innerType == 0 || head.value == 0 {
		return inner, false
	}
	values := itemValues{remaining: storage[head.end:]}
	var tagReason Reason
	inner.storageTag, tagReason = uintValue(values.next())
	switch {
	case tagReason != "":
		return inner, false
	case inner.storageTag == 1 && head.value == 1:
		return inner, true
	case inner.storageTag == 2 && head.value == 2:
		var codecReason Reason
		inner.codec, codecReason = uintValue(values.next())
		return inner, codecReason == "" && inner.codec != 0 && inner.decodedLength != 0
	case inner.storageTag > 2 && newer:
		return inner, grammar(storage) == ""
	}
	return inner, false
}

// contentShape checks the record selected by the inner type before its payload
// uses decoded-byte credit. Content values and counts are judged at step 10.
func (inner sealedInner) contentShape(known bool) Reason {
	if !known {
		return grammar(inner.content)
	}
	switch inner.innerType {
	case 8: // external
		return checkContent(12, inner.content)
	case 9: // pack
		return checkContent(13, inner.content)
	case sealedMembersInner:
		return checkRecord(inner.content, checkUint, checkUint)
	case 11: // snapshot
		return checkRecord(inner.content)
	default:
		return checkContent(inner.innerType, inner.content)
	}
}

// innerPayload checks the inner payload by step 9 of P8 section 7.2: the
// decoded length against the reader's capacity and the payload, the codec, and
// the payload digest. It returns the decoded payload.
func (inner sealedInner) innerPayload(budget *payloadBudget) ([]byte, bool) {
	if inner.decodedLength > budget.capacity.DecodedBytesPerFrame {
		return nil, false
	}
	if reason, _ := budget.charge(inner.decodedLength); reason != "" {
		return nil, false
	}
	decoded := inner.payload
	switch {
	case inner.storageTag == 1:
		if uint64(len(decoded)) != inner.decodedLength {
			return nil, false
		}
	case inner.storageTag == 2 && inner.codec == 1:
		blocks, ok := bytes.CutPrefix(decoded, zstdHeader(inner.decodedLength))
		if !ok {
			return nil, false
		}
		if decoded = decodeZstd(decoded, blocks, inner.decodedLength); decoded == nil {
			return nil, false
		}
	default:
		return nil, false
	}
	digest := hash("gts2 payload", decoded)
	return decoded, bytes.Equal(digest[:], inner.payloadDigest)
}

// openSuppress runs the procedure of P8 section 7.2 on the sealed frame at item
// index i, with ordinal as the frame's ordinal and table the key table when it
// is met. It reports whether the frame opens and its inner frame is a folded
// suppress frame, and whether the fold of the segment stops at it: in a segment
// of a registry version above 2, an opened frame whose inner type, or a value of
// its inner suppress frame, is one the reader does not know gives
// unsupported_critical (P8-33, P2-59, P2-62). failed counts, per segment key and within the read, the
// openings that ended at step 6 or 7 (P8-37); it is updated.
func (s Segment) openSuppress(i int, ordinal uint64, table []keyEntry, keys map[[32]byte][32]byte, payloads *payloadBudget, failed map[[32]byte]int, work *wireSignatureBudget) (opened, stops bool) {
	frame := s.Items[i].Frame
	// Step 1: the container checks need no key, and a sealed frame is critical.
	if !frame.Critical || frame.Transparent || frame.Malformed != "" ||
		(frame.Link != Linked && frame.Link != Healed) || frame.Payload.State != Verified {
		return false, false
	}
	// Step 2: the clear content (P8-19 to P8-22).
	keyIndex, claimed, sv, ok := sealedFields(frame.Content)
	if !ok || !frame.storedPlain || keyIndex >= uint64(len(table)) || claimed != ordinal {
		return false, false
	}
	ciphertext := frame.Payload.Decoded
	if len(ciphertext) < gcmSIVTagLength+1 || len(ciphertext) > maxSealedPlaintext+gcmSIVTagLength {
		return false, false
	}
	// Step 3: the key.
	entry := table[keyIndex]
	if entry.cipher != sealingCipher {
		return false, false
	}
	segmentKey, held := keys[entry.id]
	if !held {
		return false, false
	}
	// Step 4: the count of failed openings.
	if failed[segmentKey] >= maxFailedOpenings {
		return false, false
	}
	// Steps 5 to 7: derive, decrypt, and compare the commitment whole.
	aeadKey, commitKey := keySchedule(segmentKey)
	associated := arrayHead(5)
	associated = appendBytes(associated, s.Opener.ID[:])
	associated = appendBytes(associated, entry.id[:])
	associated = appendBytes(associated, entry.context)
	associated = appendUint(associated, keyIndex)
	associated = appendUint(associated, claimed)
	// The tag-2 charge covers the admitted ciphertext including the tag.
	if !work.debit(StageSealedOpening, 8+blocksOfEight(uint64(len(ciphertext))), true) {
		return false, false
	}
	plaintext, err := gcmSIVOpen(aeadKey, sv[:12], associated, ciphertext)
	if err != nil {
		failed[segmentKey]++
		return false, false
	}
	mac := hmac.New(sha256.New, commitKey)
	mac.Write(associated)
	mac.Write(plaintext)
	if !hmac.Equal(mac.Sum(nil), sv) {
		failed[segmentKey]++
		return false, false
	}
	return s.innerSuppress(plaintext, payloads)
}

// innerSuppress judges the authenticated plaintext by P8 steps 8 to 10. A
// malformed record spends no decoded bytes. A future codec spends the declared
// bytes at step 9 before leaving the frame unopened.
func (s Segment) innerSuppress(plaintext []byte, payloads *payloadBudget) (opened, stops bool) {
	reader := payloads.capacity.RegistryVersion
	newer := s.Opener.Registry > reader
	inner, ok := parseInner(plaintext, payloads.capacity.depthLimit(), newer)
	if !ok {
		return false, false
	}
	// Registry 3 adds the snapshot inner type. It contributes no suppress frame.
	known := inner.innerType <= sealedMembersInner || inner.innerType == 11 && min(reader, s.Opener.Registry) >= 3
	// Step 8 rejects an unknown inner type or codec in the current registry
	// and enforces the clear external frame's zero decoded length.
	if (!known || inner.codec > 1) && !newer || inner.contentShape(known) != "" ||
		inner.innerType == 8 && inner.decodedLength != 0 {
		return false, false
	}
	decoded, ok := inner.innerPayload(payloads)
	if !ok {
		return false, false
	}
	if !known {
		// Judged after step 9, as P8-32 and P8-33 say; below the registry
		// version that holds the value it was refused as malformed at step 8.
		return false, newer
	}
	if inner.innerType != suppressType {
		return false, false
	}
	if limit := payloads.capacity.depthLimit(); limit != 0 {
		if _, deep := firstDeepOffset(decoded, limit); deep {
			return false, false
		}
	}
	switch s.judgeSuppress(inner.content, decoded, reader) {
	case suppressFolds:
		return true, false
	case suppressUnknownValue:
		return false, true
	}
	return false, false
}
