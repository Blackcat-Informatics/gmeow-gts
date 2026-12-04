// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// sealedPayload is the payload_state of a sealed frame whose opening changed its payload
// state (P7 section 3.6, P8 section 7.2): a frame whose cipher or commitment refused, or
// whose inner payload is refused by the capacity, an unknown codec, the codec
// constraint, its length or its digest, is `damaged` or `unchecked` as the inner payload
// is (python/src/gts/v2/content.py, `sealed_payloads`). The second result is false for a
// frame that the opening left as the wire walk judged it.
func (b *resultBuild) sealedPayload(index, position int) (PayloadRecord, bool) {
	opening := b.wire.Segments[index].opening
	if opening == nil {
		return PayloadRecord{}, false
	}
	payload, changed := opening.payloads[position]
	if !changed {
		return PayloadRecord{}, false
	}
	return payloadRecord(payload), true
}
