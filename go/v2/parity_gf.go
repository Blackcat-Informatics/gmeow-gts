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

// gfCombine is the parity shard of row over the columns that are not nil.
func gfCombine(columns [][]byte, row, size int) []byte {
	shard := make([]byte, size)
	for column, block := range columns {
		if block != nil {
			xorInto(shard, gfScale(block, gfCoefficient(row, column)))
		}
	}
	return shard
}

// solveColumns solves the nil columns of one stripe from its parity rows that are not
// nil. The leading square submatrices of the Cauchy rows are invertible.
func solveColumns(columns, parity [][]byte, size int) map[int][]byte {
	var missing []int
	for column, block := range columns {
		if block == nil {
			missing = append(missing, column)
		}
	}
	type equation struct {
		row []byte
		rhs []byte
	}
	var equations []equation
	for row, block := range parity {
		if block == nil || len(equations) == len(missing) {
			continue
		}
		coefficients := make([]byte, len(missing))
		for index, column := range missing {
			coefficients[index] = gfCoefficient(row, column)
		}
		rhs := append([]byte(nil), block...)
		xorInto(rhs, gfCombine(columns, row, size))
		equations = append(equations, equation{coefficients, rhs})
	}
	for column := range equations {
		pivot := equations[column]
		factor := gfInverse(pivot.row[column])
		row := make([]byte, len(pivot.row))
		for index, value := range pivot.row {
			row[index] = gfMultiply(value, factor)
		}
		rhs := gfScale(pivot.rhs, factor)
		equations[column] = equation{row, rhs}
		for other := range equations {
			if other == column {
				continue
			}
			factor := equations[other].row[column]
			otherRow := make([]byte, len(row))
			for index := range row {
				otherRow[index] = equations[other].row[index] ^ gfMultiply(row[index], factor)
			}
			otherRhs := append([]byte(nil), equations[other].rhs...)
			xorInto(otherRhs, gfScale(rhs, factor))
			equations[other] = equation{otherRow, otherRhs}
		}
	}
	solved := make(map[int][]byte, len(missing))
	for index, column := range missing {
		solved[column] = equations[index].rhs
	}
	return solved
}

// solveShards solves every erased shard of a span, or reports false when a stripe has
// more than four erasures. covered is the span's bytes, parity the parity shards, and
// the two sets the indexes of the data and parity shards that failed.
func solveShards(covered, parity []byte, size int, badData, badParity map[int]bool) (data, parityShards map[int][]byte, ok bool) {
	depth := len(parity) / (size * parityRows)
	counts := make([]int, depth)
	for index := range badData {
		counts[index%depth]++
	}
	for index := range badParity {
		counts[index/parityRows]++
	}
	for _, count := range counts {
		if count > parityRows {
			return nil, nil, false
		}
	}
	data, parityShards = make(map[int][]byte), make(map[int][]byte)
	dataCount := (len(covered) + size - 1) / size
	for stripe, count := range counts {
		if count == 0 {
			continue
		}
		var indices []int
		var columns [][]byte
		for index := stripe; index < dataCount; index += depth {
			indices = append(indices, index)
			if badData[index] {
				columns = append(columns, nil)
				continue
			}
			shard := make([]byte, size)
			copy(shard, covered[index*size:min((index+1)*size, len(covered))])
			columns = append(columns, shard)
		}
		firstRow := stripe * parityRows
		blocks := make([][]byte, parityRows)
		for row := range blocks {
			if !badParity[firstRow+row] {
				blocks[row] = parity[(firstRow+row)*size : (firstRow+row+1)*size]
			}
		}
		for column, shard := range solveColumns(columns, blocks, size) {
			columns[column] = shard
			data[indices[column]] = shard
		}
		for row, block := range blocks {
			if block == nil {
				parityShards[firstRow+row] = gfCombine(columns, row, size)
			}
		}
	}
	return data, parityShards, true
}
