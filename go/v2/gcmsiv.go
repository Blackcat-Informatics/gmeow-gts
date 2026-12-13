// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
)

var errGCMSIVOpen = errors.New("aes-256-gcm-siv: authentication failed")

// gcmSIVOpen is AEAD_AES_256_GCM_SIV decryption (RFC 8452, section 5): key is
// 32 bytes, nonce 12 bytes, and sealed holds the ciphertext followed by its
// 16-byte tag. It returns the plaintext, or an error when the tag does not
// verify; no plaintext is returned then.
func gcmSIVOpen(key, nonce, associated, sealed []byte) ([]byte, error) {
	if len(key) != 32 || len(nonce) != 12 || len(sealed) < 16 {
		return nil, errGCMSIVOpen
	}
	authKey, encryptionKey, err := gcmSIVKeys(key, nonce)
	if err != nil {
		return nil, err
	}
	defer clear(authKey)
	defer clear(encryptionKey)
	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return nil, err
	}
	ciphertext, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	plaintext := gcmSIVCounter(block, tag, ciphertext)
	expected := gcmSIVTag(block, authKey, nonce, associated, plaintext)
	if subtle.ConstantTimeCompare(expected[:], tag) != 1 {
		clear(plaintext)
		return nil, errGCMSIVOpen
	}
	return plaintext, nil
}

func gcmSIVTag(block cipher.Block, authKey, nonce, associated, plaintext []byte) (expected [16]byte) {
	polyval := newPolyval(authKey)
	polyval.update(associated)
	polyval.update(plaintext)
	var lengths [16]byte
	binary.LittleEndian.PutUint64(lengths[:8], uint64(len(associated))*8)
	binary.LittleEndian.PutUint64(lengths[8:], uint64(len(plaintext))*8)
	polyval.block(lengths[:])
	sum := polyval.sum()
	for i := range nonce {
		sum[i] ^= nonce[i]
	}
	sum[15] &= 0x7f
	block.Encrypt(expected[:], sum[:])
	return expected
}

// gcmSIVKeys derives the message-authentication and message-encryption keys
// of one nonce (RFC 8452, section 4).
func gcmSIVKeys(key, nonce []byte) (authKey, encryptionKey []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	var derived [48]byte
	for i := range 6 {
		var input, output [16]byte
		binary.LittleEndian.PutUint32(input[:4], uint32(i))
		copy(input[4:], nonce)
		block.Encrypt(output[:], input[:])
		copy(derived[i*8:], output[:8])
	}
	return derived[:16], derived[16:], nil
}

// gcmSIVCounter applies the AES-CTR keystream of RFC 8452, section 4: the
// initial counter block is the tag with the top bit of its last byte set, and
// the first four bytes count, little-endian, modulo 2^32.
func gcmSIVCounter(block interface{ Encrypt(dst, src []byte) }, tag, data []byte) []byte {
	var counter [16]byte
	copy(counter[:], tag)
	counter[15] |= 0x80
	out := make([]byte, len(data))
	for offset := 0; offset < len(data); offset += 16 {
		var stream [16]byte
		block.Encrypt(stream[:], counter[:])
		for i := 0; i < 16 && offset+i < len(data); i++ {
			out[offset+i] = data[offset+i] ^ stream[i]
		}
		binary.LittleEndian.PutUint32(counter[:4], binary.LittleEndian.Uint32(counter[:4])+1)
	}
	return out
}

// polyval is POLYVAL of RFC 8452, section 3, computed through GHASH as that
// RFC's appendix A gives: byte-reverse each block and the key, and multiply the
// key by x.
type polyval struct {
	keyHigh, keyLow uint64
	high, low       uint64
}

func newPolyval(key []byte) *polyval {
	var reversed [16]byte
	for i := range reversed {
		reversed[i] = key[15-i]
	}
	high, low := binary.BigEndian.Uint64(reversed[:8]), binary.BigEndian.Uint64(reversed[8:])
	high, low = ghashMulX(high, low)
	return &polyval{keyHigh: high, keyLow: low}
}

// update absorbs data, zero-padded to a multiple of 16 bytes.
func (p *polyval) update(data []byte) {
	for len(data) > 0 {
		var padded [16]byte
		n := copy(padded[:], data)
		p.block(padded[:])
		data = data[n:]
	}
}

func (p *polyval) block(block []byte) {
	var reversed [16]byte
	for i := range reversed {
		reversed[i] = block[15-i]
	}
	p.high ^= binary.BigEndian.Uint64(reversed[:8])
	p.low ^= binary.BigEndian.Uint64(reversed[8:])
	p.high, p.low = ghashMul(p.high, p.low, p.keyHigh, p.keyLow)
}

func (p *polyval) sum() [16]byte {
	var forward, out [16]byte
	binary.BigEndian.PutUint64(forward[:8], p.high)
	binary.BigEndian.PutUint64(forward[8:], p.low)
	for i := range out {
		out[i] = forward[15-i]
	}
	return out
}

// ghashMulX multiplies a GHASH field element by x: a right shift that folds
// the bit shifted out into the reduction polynomial.
func ghashMulX(high, low uint64) (uint64, uint64) {
	// The key-derived bit selects the reduction by a mask, not a branch.
	carry := -(low & 1)
	low = low>>1 | high<<63
	high >>= 1
	return high ^ 0xe1<<56&carry, low
}

// ghashMul is the multiplication of the GHASH field (NIST SP 800-38D,
// algorithm 1), with the most significant bit as the coefficient of x^0.
func ghashMul(xHigh, xLow, yHigh, yLow uint64) (uint64, uint64) {
	var zHigh, zLow uint64
	for i := range 128 {
		var bit uint64
		if i < 64 {
			bit = xHigh >> (63 - i) & 1
		} else {
			bit = xLow >> (127 - i) & 1
		}
		mask := -bit
		zHigh ^= yHigh & mask
		zLow ^= yLow & mask
		yHigh, yLow = ghashMulX(yHigh, yLow)
	}
	return zHigh, zLow
}
