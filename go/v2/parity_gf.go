// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// This file holds the shard arithmetic of the parity frame of geometry 1 (P5 sections
// 6.1 to 6.4): the field GF(2^8) modulo 0x11D with generator 2, the Cauchy coefficients
// of the parity rows, and the solution of the erased shards of a stripe
// (python/src/gts/v2/_parity_shards.py).

var gfPowers, gfLogs = buildGFTables()

func buildGFTables() (powers [255]byte, logs [256]byte) {
	value := 1
	for exponent := range 255 {
		powers[exponent] = byte(value)
		logs[value] = byte(exponent)
		value <<= 1
		if value >= 256 {
			value ^= 0x11D
		}
	}
	return powers, logs
}

func gfMultiply(left, right byte) byte {
	if left == 0 || right == 0 {
		return 0
	}
	return gfPowers[(int(gfLogs[left])+int(gfLogs[right]))%255]
}

func gfInverse(value byte) byte { return gfPowers[(255-int(gfLogs[value]))%255] }

// gfCoefficient is the coefficient of data column column in parity row row.
func gfCoefficient(row, column int) byte { return gfInverse(byte((255 - row) ^ column)) }

// gfScale multiplies every byte of shard by coefficient.
func gfScale(shard []byte, coefficient byte) []byte {
	out := make([]byte, len(shard))
	for index, value := range shard {
		out[index] = gfMultiply(coefficient, value)
	}
	return out
}

func xorInto(target, source []byte) {
	for index := range target {
		target[index] ^= source[index]
	}
}
