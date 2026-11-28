// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// This file holds a test-only encoder of the parity frame of P5 section 6, geometry_1, written
// from the text of that section. The reader under test neither encodes nor recovers parity, so
// no production implementation is checked by it. The checks below it hold the encoder to the
// worked values and the row prefixes of the text, and to the parity frames of the published
// vectors under vectors/v2/P5.

const (
	parityDataShards   = 64 // k of section 6.2
	parityShardsPerRow = 4  // m of section 6.2
	paritySpanLength   = 4194304
)

// gfTables are the exp and log tables of section 6.1: the field GF(2^8) modulo 0x11D, generator 2.
type gfTables struct {
	exp [255]byte
	log [256]byte
}

func newGFTables() *gfTables {
	tables := &gfTables{}
	value := 1
	for step := 0; step < 255; step++ {
		tables.exp[step] = byte(value)
		tables.log[value] = byte(step)
		value <<= 1
		if value >= 256 {
			value ^= 0x11D
		}
	}
	return tables
}

// mul is a * b: 0 when either is 0, otherwise exp[(log[a] + log[b]) mod 255].
func (g *gfTables) mul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return g.exp[(int(g.log[a])+int(g.log[b]))%255]
}

// inv is a^-1 = exp[(255 - log[a]) mod 255] for a not 0.
func (g *gfTables) inv(a byte) byte {
	if a == 0 {
		panic("0 has no inverse")
	}
	return g.exp[(255-int(g.log[a]))%255]
}

// cauchyMatrix is C of section 6.2: x_i = 255 - i, y_j = j, C[i][j] = (x_i XOR y_j)^-1.
func (g *gfTables) cauchyMatrix() [parityShardsPerRow][parityDataShards]byte {
	var matrix [parityShardsPerRow][parityDataShards]byte
	for i := range matrix {
		for j := range matrix[i] {
			matrix[i][j] = g.inv(byte(255-i) ^ byte(j))
		}
	}
	return matrix
}

// parityShardLength is z of section 6.4 step 0, a function of the span length n alone.
func parityShardLength(n int) int {
	if n >= 262144 {
		return 4096
	}
	z := 64
	for z < (n+63)/64 {
		z *= 2
	}
	return z
}

// shardDigest is the first 16 bytes of H_ctx(shard, the shard).
func shardDigest(shard []byte) []byte {
	digest := hash("gts2 shard", shard)
	return digest[:16]
}

// encodeParity returns the table digest and the payload of the parity frame of the span, the
// bytes [first, end) of the stream, in the segment whose opener identifier is h0 (section 6.4
// and 6.5).
func encodeParity(span []byte, h0 Digest) (Digest, []byte) {
	field := newGFTables()
	matrix := field.cauchyMatrix()
	z := parityShardLength(len(span))
	shards := (len(span) + z - 1) / z
	depth := (shards + parityDataShards - 1) / parityDataShards
	dataShard := func(g int) []byte {
		shard := make([]byte, z)
		if g < shards {
			copy(shard, span[g*z:min((g+1)*z, len(span))])
		}
		return shard
	}

	dataDigests := make([][]byte, shards)
	for g := range dataDigests {
		dataDigests[g] = shardDigest(dataShard(g))
	}
	var parity []byte
	var parityDigests [][]byte
	for s := 0; s < depth; s++ {
		rows := make([][]byte, parityShardsPerRow)
		for i := range rows {
			rows[i] = make([]byte, z)
		}
		for j := 0; j < parityDataShards; j++ {
			shard := dataShard(s + j*depth)
			for i := range rows {
				for b, value := range shard {
					rows[i][b] ^= field.mul(matrix[i][j], value)
				}
			}
		}
		for _, row := range rows {
			parity = append(parity, row...)
			parityDigests = append(parityDigests, shardDigest(row))
		}
	}

	list := func(entries [][]byte) []byte {
		out := arrayHead(uint64(len(entries)))
		for _, entry := range entries {
			out = appendBytes(out, entry)
		}
		return out
	}
	table := append(arrayHead(3), appendBytes(nil, h0[:])...)
	table = append(table, list(dataDigests)...)
	table = append(table, list(parityDigests)...)
	payload := append(arrayHead(3), list(dataDigests)...)
	payload = append(payload, list(parityDigests)...)
	payload = appendBytes(payload, parity)
	return hash("gts2 parity table", table), payload
}

// parityContent is the content record of a parity frame of geometry_1 (section 6.5).
func parityContent(first, end uint64, anchor, tableDigest Digest) []byte {
	content := appendUint(arrayHead(5), 1)
	content = appendUint(content, first)
	content = appendUint(content, end)
	content = appendBytes(content, anchor[:])
	return appendBytes(content, tableDigest[:])
}

// appendParityFrame writes the parity frame of the span [first, end) of the stream into the
// writer, with the given anchor, and returns the frame's identifier. A nil sign writes no
// signature; otherwise sign returns the signatures element for the frame's identifier.
func appendParityFrame(t *testing.T, writer *SegmentWriter, stream []byte, first, end uint64, anchor Digest, sign func(Digest) ([]byte, error)) Digest {
	t.Helper()
	table, payload := encodeParity(stream[first:end], writer.opener)
	content := parityContent(first, end, anchor, table)
	var id Digest
	var err error
	if sign == nil {
		id, err = writer.Append(parityType, content, payload)
	} else {
		id, err = writer.append(parityType, content, payload, sign)
	}
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestParityFieldMatchesWorkedValues protects the field of section 6.1: the first twelve powers
// of the generator and the three worked products of the text.
func TestParityFieldMatchesWorkedValues(t *testing.T) {
	field := newGFTables()
	want := []byte{0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1d, 0x3a, 0x74, 0xe8}
	if !bytes.Equal(field.exp[:12], want) {
		t.Fatalf("exp[0..11] = % x, want % x", field.exp[:12], want)
	}
	for _, product := range []struct{ a, b, want byte }{{0x02, 0x80, 0x1d}, {0x03, 0x0e, 0x12}, {0xff, 0xfd, 0x01}} {
		if got := field.mul(product.a, product.b); got != product.want {
			t.Errorf("%02x * %02x = %02x, want %02x", product.a, product.b, got, product.want)
		}
	}
	if field.log[0xff] != 175 || field.log[0xfd] != 80 {
		t.Errorf("log[ff] = %d and log[fd] = %d, want 175 and 80", field.log[0xff], field.log[0xfd])
	}
}

// TestParityMatrixMatchesRowPrefixes protects the Cauchy matrix of section 6.2: row 0 begins
// fd 7e ff 7f, row 3 begins 7f ff 7e fd, and C[3][1] is ff.
func TestParityMatrixMatchesRowPrefixes(t *testing.T) {
	matrix := newGFTables().cauchyMatrix()
	if !bytes.Equal(matrix[0][:4], []byte{0xfd, 0x7e, 0xff, 0x7f}) {
		t.Errorf("row 0 begins % x, want fd 7e ff 7f", matrix[0][:4])
	}
	if !bytes.Equal(matrix[3][:4], []byte{0x7f, 0xff, 0x7e, 0xfd}) {
		t.Errorf("row 3 begins % x, want 7f ff 7e fd", matrix[3][:4])
	}
	if matrix[3][1] != 0xff {
		t.Errorf("C[3][1] = %02x, want ff", matrix[3][1])
	}
}

// TestParityShardLengthMatchesWorkedSpans protects section 6.4 step 0 at the spans the text
// works: z is 64 for 4096 bytes, 1024 for 65536, and 4096 from 131073 bytes up.
func TestParityShardLengthMatchesWorkedSpans(t *testing.T) {
	for _, span := range []struct{ n, z int }{{1, 64}, {4096, 64}, {65536, 1024}, {131073, 4096}, {262143, 4096}, {262144, 4096}, {paritySpanLength, 4096}} {
		if got := parityShardLength(span.n); got != span.z {
			t.Errorf("z of %d bytes = %d, want %d", span.n, got, span.z)
		}
	}
}

// TestParityEncoderReproducesPublishedVectors protects the encoder against the parity frames of
// the published P5 vectors. Each named vector holds clean parity frames; the encoder is given
// the bytes of the stream that stand under a frame, and its payload and content must equal
// the frame's.
func TestParityEncoderReproducesPublishedVectors(t *testing.T) {
	names := []string{"parity-base", "parity-span-4096", "parity-span-65536", "parity-span-262143", "parity-span-262144", "parity-short-run.intact"}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "v2", "P5", name+".bin"))
			if err != nil {
				t.Fatal(err)
			}
			checkParityFrames(t, data)
		})
	}
}

// checkParityFrames walks a segment, accumulates its stream S (everything but transparent
// frames and the closing items), and holds the encoder to every parity frame it meets.
func checkParityFrames(t *testing.T, data []byte) {
	t.Helper()
	headerEnd, reason := itemEnd(data, 0)
	if reason != "" {
		t.Fatalf("header: %s", reason)
	}
	opener := hash("gts2 header", data[:headerEnd])
	frames, _ := storedFramesFrom(t, data, headerEnd)
	stream := bytes.Clone(data[:headerEnd])
	checked := 0
	start := headerEnd
	head := opener
	for _, frame := range frames {
		if frame.frameType != parityType {
			stream = append(stream, data[start:frame.end]...)
			// The identifier is the 32 bytes before the signature list.
			idEnd := frame.end - len(frame.signatures)
			copy(head[:], data[idEnd-32:idEnd])
			start = frame.end
			continue
		}
		first, end, anchor := parityContentFields(t, frame.content)
		if anchor != head {
			t.Fatalf("anchor % x is not the predecessor % x", anchor, head)
		}
		table, payload := encodeParity(stream[first:end], opener)
		if got := parityContent(first, end, anchor, table); !bytes.Equal(got, frame.content) {
			t.Fatalf("content differs:\n got % x\nwant % x", got, frame.content)
		}
		if !bytes.Equal(payload, frame.payload) {
			t.Fatalf("payload of the span [%d, %d) differs (%d bytes, want %d)", first, end, len(payload), len(frame.payload))
		}
		checked++
		start = frame.end
	}
	if checked == 0 {
		t.Fatal("the vector holds no parity frame")
	}
}

// parityContentFields returns first, end and anchor of a parity content record.
func parityContentFields(t *testing.T, content []byte) (uint64, uint64, Digest) {
	t.Helper()
	position := 2 // the array head and the geometry
	var numbers [2]uint64
	for i := range numbers {
		next, reason := itemEnd(content, position)
		if reason != "" {
			t.Fatalf("content: %s", reason)
		}
		value, reason := uintValue(content[position:next])
		if reason != "" {
			t.Fatalf("content: %s", reason)
		}
		numbers[i], position = value, next
	}
	var anchor Digest
	copy(anchor[:], content[position+2:position+34])
	return numbers[0], numbers[1], anchor
}
