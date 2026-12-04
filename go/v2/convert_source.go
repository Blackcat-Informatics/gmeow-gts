// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"errors"
	"io"
	"math"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
	"github.com/zeebo/blake3"
)

// This file ports python/src/gts/v2/conversion_source.py: the first-generation items that
// P9 conversion reads, with the item rule (P9 section 8.2) that each one meets, and the
// bounds of the converter's capacity on the source (P9 section 8.3).

// The item rules of P9 section 8.2 that the reading of a source item states. A rule of 0
// is none.
const (
	ruleNone = 0
	// Rule 0 of the stop table names the capacity; the item rules are 1 to 14.
	ruleHeader       = 1
	ruleFraming      = 2
	ruleIdentity     = 3
	ruleTorn         = 4
	rulePayloadCodec = 7
	rulePayloadShape = 8
	ruleFrameType    = 12
)

// sourceBoundary is the exact range of an item of the source; rule is ruleFraming or
// ruleTorn for the terminal item that no complete item delimits.
type sourceBoundary struct {
	offset, end int
	rule        int
}

// sourceItem is the observation of one item of the source (python `SourceItem`).
type sourceItem struct {
	boundary        sourceBoundary
	envelope        legacyValue
	header          bool
	kind            string
	hasKind         bool
	payload         legacyValue
	decodedSize     int
	rule            int
	exceedsCapacity bool
	idHolds         bool
}

// sourceBoundaryAt delimits one item up to the stored-byte limit. A torn or
// undelimitable terminal item extends to the end of the source (P9 §3.1).
// When the limit cuts an unfinished item short, admission refuses its size
// before using its framing rule.
func sourceBoundaryAt(data []byte, offset int, limit uint64) sourceBoundary {
	last := offset + int(min(uint64(len(data)-offset), limit))
	end, reason := itemEnd(data[:last], offset)
	if reason == "" {
		return sourceBoundary{offset: offset, end: end}
	}
	rule := ruleFraming
	if reason == TornTail {
		rule = ruleTorn
	}
	return sourceBoundary{offset, len(data), rule}
}

// knownClass reports whether a codec class is one that a first-generation catalogue states.
func knownClass(class legacyValue) bool {
	return class.isText("encode") || class.isText("compress") || class.isText("encrypt")
}

// legacyCodec is an entry of the transform catalogue of a source segment.
type legacyCodec struct {
	name, class string
	dictionary  []byte
}

var unavailableCodec = legacyCodec{class: "encode"}

// validCatalog judges the catalogue and the dictionaries of a source header.
func validCatalog(catalog, dictionaries legacyValue) bool {
	if catalog.kind != lvMap || dictionaries.kind != lvMap {
		return false
	}
	names := make(map[string]struct{})
	for _, entry := range dictionaries.entries {
		if entry.key.kind != lvText || entry.value.kind != lvBytes {
			return false
		}
		names[string(entry.key.data)] = struct{}{}
	}
	for _, entry := range catalog.entries {
		fields := entry.value.fields()
		class := fields["cls"]
		if _, unsigned := entry.key.uint(); !unsigned || fields["name"].kind != lvText || !knownClass(class) {
			return false
		}
		if reference, present := fields["dct"]; present {
			if _, known := names[string(reference.data)]; reference.kind != lvText || !known {
				return false
			}
		}
	}
	return true
}

// catalogOf is the codecs of a source header by identifier (python `_catalog`).
func catalogOf(header map[string]legacyValue) map[uint64]legacyCodec {
	codecs := make(map[uint64]legacyCodec)
	catalog := header["cat"]
	dictionaries := header["dct"].fields()
	for _, entry := range catalog.entries {
		key, unsigned := entry.key.uint()
		fields := entry.value.fields()
		name, class := fields["name"], fields["cls"]
		if catalog.kind != lvMap || !unsigned || name.kind != lvText {
			continue
		}
		if !knownClass(class) {
			continue
		}
		codec := legacyCodec{name: string(name.data), class: string(class.data)}
		if codec.name == "zstd" {
			if tag, has := fields["dct"]; has {
				selected, held := dictionaries[string(tag.data)]
				if tag.kind != lvText || !held || selected.kind != lvBytes {
					continue
				}
				codec.dictionary = selected.data
			}
		}
		if codec.name == "identity" || codec.name == "gzip" || codec.name == "zstd" || codec.class == "encrypt" {
			codecs[key] = codec
		}
	}
	return codecs
}

// mmrRoot is the first-generation index root of an ordered frame prefix (python
// `root_for_ids`).
func mmrRoot(ids [][]byte) []byte {
	type peak struct {
		height uint64
		hash   []byte
	}
	sum := func(items ...[]byte) []byte { d := blake3.Sum256(encArray(items...)); return d[:] }
	var peaks []peak
	for index, id := range ids {
		current := peak{0, sum(encText("gts-mmr-leaf-v1"), encUint(uint64(index)), encBytes(id))}
		for len(peaks) != 0 && peaks[len(peaks)-1].height == current.height {
			left := peaks[len(peaks)-1]
			peaks = peaks[:len(peaks)-1]
			current = peak{current.height + 1, sum(encText("gts-mmr-parent-v1"), encUint(current.height+1), encBytes(left.hash), encBytes(current.hash))}
		}
		peaks = append(peaks, current)
	}
	values := make([][]byte, len(peaks))
	for index, p := range peaks {
		values[index] = encArray(encUint(p.height), encBytes(p.hash))
	}
	return sum(encText("gts-mmr-root-v1"), encUint(uint64(len(ids))), encArray(values...))
}

// indexHolds judges the count, head and root that a source index states against the
// identifiers before it.
func indexHolds(payload legacyValue, identifiers [][]byte) bool {
	fields := payload.fields()
	countValue, hasCount := fields["count"]
	_, hasHead := fields["head"]
	_, hasRoot := fields["mmr"]
	if !hasCount {
		return !hasHead && !hasRoot
	}
	count, unsigned := countValue.uint()
	if !unsigned || count > uint64(len(identifiers)) {
		return false
	}
	if head := fields["head"]; count != 0 && hasHead && (head.kind != lvBytes || !bytes.Equal(head.data, identifiers[count-1])) {
		return false
	}
	return !hasRoot || (fields["mmr"].kind == lvBytes && bytes.Equal(fields["mmr"].data, mmrRoot(identifiers[:count])))
}

// wirePayloadSize measures the original bytes of a directly carried payload of a frame
// map (python `_wire_payload_size`).
func wirePayloadSize(data []byte, offset int, envelope legacyValue) int {
	h, _ := readHead(data, offset)
	position, size := h.end, 0
	for _, entry := range envelope.entries {
		start, _ := itemEnd(data, position)
		position, _ = itemEnd(data, start)
		if entry.key.isText("d") {
			size = position - start
		}
	}
	return size
}

// plainPayloadShape judges the shape of a payload that no transform carried.
func plainPayloadShape(kind string, value legacyValue, present bool) bool {
	switch {
	case kind == "terms" || kind == "quads" || kind == "reifies" || kind == "annot":
		return value.kind == lvArray
	case kind == "snapshot" && value.kind == lvMap:
		fields := value.fields()
		for _, key := range []string{"terms", "quads", "reifies", "annot"} {
			if field, held := fields[key]; held && field.kind != lvArray {
				return false
			}
		}
		blobs, held := fields["blobs"]
		return !held || blobs.kind == lvMap
	case kind == "snapshot" || kind == "index":
		return value.kind == lvMap
	case kind == "blob":
		return !present || value.kind == lvBytes
	}
	return true
}

var errPayloadLimit = errors.New("decoded payload exceeds its byte budget")

// decodeLegacyChain reverses a codec chain, last to first, within limit octets of
// output. A nil error with ok false means that a codec is unavailable (an encrypt-class
// or unknown codec); a decoding error is a damaged payload; errPayloadLimit is the
// capacity.
func decodeLegacyChain(chain []legacyCodec, data []byte, limit int) (out []byte, unavailable bool, err error) {
	for step := len(chain) - 1; step >= 0; step-- {
		codec := chain[step]
		var readerErr error
		switch {
		case codec.class == "encrypt":
			return nil, true, nil
		case codec.name == "identity":
		case codec.name == "gzip":
			var reader io.Reader
			if reader, readerErr = gzip.NewReader(bytes.NewReader(data)); readerErr == nil {
				data, readerErr = readLimited(reader, limit)
			}
		case codec.name == "zstd":
			var decoder *zstd.Decoder
			options := []zstd.DOption{zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(1 << 27)}
			if codec.dictionary != nil {
				options = append(options, zstd.WithDecoderDicts(codec.dictionary))
			}
			if decoder, readerErr = zstd.NewReader(bytes.NewReader(data), options...); readerErr == nil {
				data, readerErr = readLimited(decoder, limit)
				decoder.Close()
			}
		default:
			return nil, true, nil
		}
		if errors.Is(readerErr, errPayloadLimit) {
			return nil, false, readerErr
		}
		if readerErr != nil {
			return nil, false, readerErr
		}
		if len(data) > limit {
			return nil, false, errPayloadLimit
		}
	}
	return data, false, nil
}

// readLimited reads all of reader, failing with errPayloadLimit past limit octets.
func readLimited(reader io.Reader, limit int) ([]byte, error) {
	bounded := reader
	if limit < math.MaxInt64 {
		bounded = io.LimitReader(reader, int64(limit)+1)
	}
	out, err := io.ReadAll(bounded)
	if err != nil {
		return nil, err
	}
	if len(out) > limit {
		return nil, errPayloadLimit
	}
	return out, nil
}

// sourcePayload is the payload of a frame, its decoded size and the rule that its codecs
// or shape meet (python `_payload`).
func sourcePayload(data []byte, start int, envelope legacyValue, frame map[string]legacyValue, kind string, codecs map[uint64]legacyCodec, limit int) (payload legacyValue, size, rule int, err error) {
	value := frame["d"]
	transforms, hasTransforms := frame["x"]
	if hasTransforms && transforms.kind != lvArray {
		return legacyValue{}, 0, rulePayloadCodec, nil
	}
	_, present := frame["d"]
	if len(transforms.items) == 0 {
		size = len(value.data)
		if value.kind != lvBytes {
			size = wirePayloadSize(data, start, envelope)
		}
		if size > limit {
			return legacyValue{}, 0, 0, errPayloadLimit
		}
		if plainPayloadShape(kind, value, present) {
			return value, size, ruleNone, nil
		}
		return value, size, rulePayloadShape, nil
	}
	chain := make([]legacyCodec, len(transforms.items))
	known := true
	for index, ident := range transforms.items {
		id, unsigned := ident.uint()
		codec, held := codecs[id]
		if !unsigned || !held {
			codec = unavailableCodec
		}
		chain[index] = codec
		known = known && unsigned && held && codec.class != "encrypt"
	}
	failed := rulePayloadCodec
	if known {
		failed = rulePayloadShape
	}
	if value.kind != lvBytes {
		return legacyValue{}, 0, failed, nil
	}
	decoded, unavailable, err := decodeLegacyChain(chain, value.data, limit)
	switch {
	case errors.Is(err, errPayloadLimit):
		return legacyValue{}, 0, 0, err
	case unavailable:
		return legacyValue{}, 0, rulePayloadCodec, nil
	case err != nil:
		//nolint:nilerr // a payload that does not decode is an item rule of the source, not a failure of the read
		return legacyValue{}, 0, failed, nil
	case kind == "blob":
		return legacyValue{kind: lvBytes, data: decoded}, len(decoded), ruleNone, nil
	}
	end, reason := itemEnd(decoded, 0)
	if reason != "" {
		return legacyValue{}, len(decoded), rulePayloadShape, nil
	}
	item, err := decodeLegacyItem(decoded, 0, end)
	if err != nil {
		return legacyValue{}, 0, 0, err
	}
	if end == len(decoded) && plainPayloadShape(kind, item.value, true) {
		return item.value, len(decoded), ruleNone, nil
	}
	return item.value, len(decoded), rulePayloadShape, nil
}

// legacyKinds are the frame types of a first-generation file that conversion maps.
var legacyKinds = map[string]struct{}{
	"terms": {}, "quads": {}, "reifies": {}, "annot": {}, "blob": {}, "suppress": {},
	"snapshot": {}, "meta": {}, "index": {},
}

// readSourceItems visits the bounded P9 item observations of the source, ending at the
// first item that exceeds the capacity.
func readSourceItems(data []byte, capacity ReadCapacity, visit func(sourceItem)) error {
	if len(data) == 0 {
		visit(sourceItem{rule: ruleHeader})
		return nil
	}
	codecs := map[uint64]legacyCodec{}
	var previous []byte
	var identifiers [][]byte
	var decodedTotal uint64
	for index, offset := 0, 0; offset < len(data); index++ {
		if uint64(index) >= capacity.ItemsPerRead {
			visit(sourceItem{boundary: sourceBoundary{offset: offset}, exceedsCapacity: true})
			return nil
		}
		boundary := sourceBoundaryAt(data, offset, capacity.StoredBytesPerFrame)
		offset = boundary.end
		start, end := boundary.offset, boundary.end
		if uint64(end-start) > capacity.StoredBytesPerFrame {
			visit(sourceItem{boundary: boundary, exceedsCapacity: true})
			return nil
		}
		if boundary.rule != 0 {
			visit(sourceItem{boundary: boundary, rule: boundary.rule})
			return nil
		}
		decoded, err := decodeLegacyItem(data, start, end)
		if err != nil {
			return err
		}
		item := decoded.value
		raw := item
		tagged := item.kind == lvTag
		if tagged {
			item = item.items[0]
		}
		fields := item.fields()
		_, hasGts := fields["gts"]
		_, hasType := fields["t"]
		if hasGts && !hasType {
			magic, version := fields["gts"], fields["v"]
			number, _ := version.uint()
			valid := magic.isText("GTS1") && version.kind == lvInt && !version.neg && number == 1 &&
				validCatalog(fields["cat"], dictionaryOf(fields)) && (!tagged || raw.num == 55799)
			rule := ruleNone
			switch {
			case !valid:
				rule = ruleHeader
			case !sourceIDMatches(item, true):
				rule = ruleIdentity
			}
			codecs = catalogOf(fields)
			previous = nil
			if identifier := fields["id"]; identifier.kind == lvBytes {
				previous = identifier.data
			}
			identifiers = identifiers[:0]
			visit(sourceItem{boundary: boundary, envelope: item, header: true, rule: rule})
			continue
		}
		kind := fields["t"]
		if raw.kind != lvMap || kind.kind != lvText {
			rule := ruleFraming
			if index == 0 {
				rule = ruleHeader
			}
			visit(sourceItem{boundary: boundary, rule: rule})
			continue
		}
		if index == 0 {
			visit(sourceItem{boundary: boundary, envelope: raw, kind: string(kind.data), hasKind: true, rule: ruleHeader})
			continue
		}
		payload, size, rule, err := sourcePayload(data, start, raw, fields, string(kind.data), codecs, int(min(capacity.DecodedBytesPerFrame, 1<<62)))
		if errors.Is(err, errPayloadLimit) {
			visit(sourceItem{boundary: boundary, exceedsCapacity: true})
			return nil
		}
		if err != nil {
			return err
		}
		decodedTotal += uint64(size)
		if decodedTotal > capacity.DecodedBytesPerRead {
			visit(sourceItem{boundary: boundary, exceedsCapacity: true})
			return nil
		}
		idHolds := sourceIDMatches(raw, false)
		_, known := legacyKinds[string(kind.data)]
		prev := fields["prev"]
		switch {
		case !idHolds || previous == nil || prev.kind != lvBytes || !bytes.Equal(prev.data, previous) ||
			(string(kind.data) == "index" && payload.kind == lvMap && !indexHolds(payload, identifiers)):
			rule = ruleIdentity
		case rule == ruleNone && !known:
			rule = ruleFrameType
		}
		previous = nil
		if identifier := fields["id"]; identifier.kind == lvBytes {
			previous = identifier.data
		}
		identifiers = append(identifiers, append([]byte{}, previous...))
		visit(sourceItem{
			boundary: boundary, envelope: raw, kind: string(kind.data), hasKind: true, payload: payload,
			decodedSize: size, rule: rule, idHolds: idHolds,
		})
	}
	return nil
}

// dictionaryOf is the dct field of a header, or the empty map.
func dictionaryOf(fields map[string]legacyValue) legacyValue {
	if dictionaries, held := fields["dct"]; held {
		return dictionaries
	}
	return legacyValue{kind: lvMap}
}
