// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"encoding/hex"
	"slices"

	"github.com/zeebo/blake3"
)

// This file ports python/src/gts/v2/conversion_blobs.py: the blob declarations of a
// first-generation file and their projection into the blob set and the bindings of the
// fold (P9 section 5.9).

var blobFieldSet = map[string]struct{}{"digest": {}, "mt": {}, "rep": {}}

// blobItemError is a P9 item rule that a blob field of the source meets, with the
// declaration that met it.
type blobItemError struct {
	rule     int
	location blobLocation
}

func (e *blobItemError) order() [3]int {
	return [3]int{e.location.segment, e.location.position, e.rule}
}

// earlierBlobError is the failure that the order of the stop table puts first.
func earlierBlobError(stop, other *blobItemError) *blobItemError {
	if stop == nil {
		return other
	}
	otherOrder, stopOrder := other.order(), stop.order()
	if slices.Compare(otherOrder[:], stopOrder[:]) < 0 {
		return other
	}
	return stop
}

func digestText(value []byte) string { return "blake3:" + hex.EncodeToString(value) }

// matchesDigest reports whether a stored digest value names the digest: its 32 octets or
// their text.
func matchesDigest(value legacyValue, digest []byte) bool {
	return (value.kind == lvBytes && bytes.Equal(value.data, digest)) ||
		(value.kind == lvText && string(value.data) == digestText(digest))
}

// invalidPubText reports whether a member of a blob's pub holds text that is not UTF-8.
func invalidPubText(key, value legacyValue) bool {
	switch {
	case key.isText("digest"):
		return false
	case key.isText("mt"), key.isText("rep"):
		return value.kind == lvInvalidText
	}
	return key.containsInvalidText() || value.containsInvalidText()
}

type blobSource struct {
	digest   blobDigest
	body     []byte
	hasBody  bool
	pub      legacyValue
	location blobLocation
}

// blobImage is what a blob digest is in the fold: the node of its metadata, when it has
// one, and the reference of its bytes, when the file holds them.
type blobImage struct {
	node         int
	hasNode      bool
	reference    blobRef
	hasReference bool
}

// blobOccurrence is a declaration of a digest at a frame, with the image it has there.
type blobOccurrence struct {
	digest blobDigest
	image  blobImage
}

// convertedBlobs is what the blob declarations of a file contribute to the fold.
type convertedBlobs struct {
	declarations []blobDeclaration
	bindings     []resolvedBinding
	images       map[blobDigest]blobImage
	frames       map[recordLocation][]blobOccurrence
	// order are the frames in the order that they were first declared.
	order []recordLocation
}

// mergePub merges the pub maps of the declarations of one digest and notes the first
// invalid text in them.
func mergePub(group []blobSource, stop *blobItemError) (legacyValue, *blobItemError) {
	type member struct {
		entry    legacyEntry
		location blobLocation
	}
	byKey := make(map[string]member)
	for _, item := range group {
		for _, entry := range item.pub.entries {
			byKey[string(encodeLegacy(entry.key, floatKey))] = member{entry, item.location}
		}
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	merged := legacyValue{kind: lvMap}
	for _, key := range keys {
		found := byKey[key]
		merged.entries = append(merged.entries, found.entry)
		if invalidPubText(found.entry.key, found.entry.value) {
			stop = earlierBlobError(stop, &blobItemError{9, found.location})
		}
	}
	return merged, stop
}

// conversionBlobs resolves the digest texts of a file only after all its digests are held.
type conversionBlobs struct {
	declarations []blobSource
	held         map[string]string
	stop         *blobItemError
}

func newConversionBlobs() *conversionBlobs { return &conversionBlobs{held: make(map[string]string)} }

func (c *conversionBlobs) note(rule int, location blobLocation) {
	c.stop = earlierBlobError(c.stop, &blobItemError{rule, location})
}

// holdDigest remembers a stored frame identifier or a digest in a digest position.
func (c *conversionBlobs) holdDigest(value legacyValue) {
	if value.isBytes32() {
		c.held[digestText(value.data)] = string(value.data)
	}
}

// resolve resolves a digest position against every digest that the source holds.
func (c *conversionBlobs) resolve(digest blobDigest) blobDigest {
	if !digest.text {
		return digest
	}
	if octets, held := c.held[digest.value]; held {
		return blobDigest{value: octets}
	}
	return digest
}

// addFrame judges one blob frame and collects its declaration before the pubs merge.
func (c *conversionBlobs) addFrame(frame, payload legacyValue, location blobLocation) {
	fields := frame.fields()
	pubField, hasPub := fields["pub"]
	pub := legacyValue{kind: lvMap}
	if hasPub && pubField.kind == lvMap {
		pub = pubField
	}
	metadata := make(map[string]legacyValue)
	for name, value := range pub.fields() {
		if _, known := blobFieldSet[name]; known {
			metadata[name] = value
		}
	}
	stored, hasStored := metadata["digest"]
	c.holdDigest(stored)
	body, hasBody := payload.data, payload.kind == lvBytes
	if !hasBody {
		extension, hasX := fields["x"]
		_, hasData := fields["d"]
		if hasData || (hasX && (extension.kind != lvArray || len(extension.items) != 0)) {
			c.note(8, location)
			return
		}
	}
	var digest blobDigest
	hasDigest := false
	switch {
	case hasBody:
		sum := blake3.Sum256(body)
		digest, hasDigest = blobDigest{value: string(sum[:])}, true
		if hasStored && !matchesDigest(stored, sum[:]) {
			c.note(6, location)
		}
	case hasStored && (stored.kind == lvText || stored.isBytes32()):
		digest, hasDigest = blobDigest{text: stored.kind == lvText, value: string(stored.data)}, true
	default:
		invalid := hasStored && stored.kind == lvInvalidText
		for _, entry := range pub.entries {
			invalid = invalid || invalidPubText(entry.key, entry.value)
		}
		if invalid {
			c.note(9, location)
		}
		c.note(14, location)
	}
	for _, value := range frameValues("blob", frame, payload) {
		if value.value.containsInvalidText() {
			c.note(9, location)
			break
		}
	}
	if hasPub && pubField.kind != lvMap {
		c.note(14, location)
	}
	for _, key := range []string{"mt", "rep"} {
		if value, held := metadata[key]; held && value.kind != lvText && value.kind != lvInvalidText {
			c.note(14, location)
		}
	}
	if hasDigest {
		c.add(digest, body, hasBody, pub, location)
	}
}

// addSnapshot collects the blobs of a snapshot and judges all its entries at the item.
func (c *conversionBlobs) addSnapshot(payload legacyValue, location blobLocation) {
	if payload.kind != lvMap {
		c.note(8, location)
		return
	}
	blobs, held := payload.fields()["blobs"]
	if !held {
		blobs = legacyValue{kind: lvMap}
	}
	if blobs.kind != lvMap {
		c.note(8, location)
		return
	}
	for index, entry := range blobs.entries {
		c.holdDigest(entry.key)
		if entry.value.kind != lvBytes {
			c.note(14, location)
			continue
		}
		sum := blake3.Sum256(entry.value.data)
		if !matchesDigest(entry.key, sum[:]) {
			c.note(6, location)
		}
		member := location
		member.member, member.hasMember = index, true
		c.add(blobDigest{value: string(sum[:])}, entry.value.data, true, legacyValue{kind: lvMap}, member)
	}
}

func (c *conversionBlobs) add(digest blobDigest, body []byte, hasBody bool, pub legacyValue, location blobLocation) {
	if !digest.text {
		c.holdDigest(legacyValue{kind: lvBytes, data: digest.octets()})
	}
	c.declarations = append(c.declarations, blobSource{digest, body, hasBody, pub, location})
}

// project merges the declarations and adds their RDF and v2 blob bindings; it returns the
// item rule that the first failure meets as a *blobItemError.
func (c *conversionBlobs) project(graph *conversionGraph) (*convertedBlobs, *blobItemError) {
	groups := make(map[blobDigest][]blobSource)
	var order []blobDigest
	for _, declaration := range c.declarations {
		digest := c.resolve(declaration.digest)
		if _, seen := groups[digest]; !seen {
			order = append(order, digest)
		}
		groups[digest] = append(groups[digest], declaration)
	}
	type merged struct {
		digest blobDigest
		pub    legacyValue
		held   *blobSource
	}
	stop := c.stop
	var all []merged
	for _, digest := range order {
		group := groups[digest]
		var pub legacyValue
		pub, stop = mergePub(group, stop)
		var held *blobSource
		for index := range group {
			if group[index].hasBody {
				held = &group[index]
				break
			}
		}
		all = append(all, merged{digest, pub, held})
	}
	if stop != nil {
		return nil, stop
	}
	out := &convertedBlobs{
		images: make(map[blobDigest]blobImage),
		frames: make(map[recordLocation][]blobOccurrence),
	}
	for _, item := range all {
		fields := item.pub.fields()
		mediaType, hasMedia := blobText(fields, "mt")
		representation, hasRepresentation := blobText(fields, "rep")
		extra := item.pub.extensions(blobFieldSet)
		var image blobImage
		if item.held == nil {
			image.node, image.hasNode = graph.addBlob(item.digest, optionalText(mediaType, hasMedia), optionalText(representation, hasRepresentation), extra, true), true
		} else {
			name := blobRef{algorithm: 1, digest: unitName(item.held.body)}
			image.reference, image.hasReference = name, true
			out.declarations = append(out.declarations, blobDeclaration{
				location: item.held.location, name: name, length: uint64(len(item.held.body)),
				mediaType: mediaType, hasMedia: hasMedia, state: blobComplete, payload: [][]byte{item.held.body},
			})
			if hasRepresentation || len(extra.entries) != 0 {
				image.node, image.hasNode = graph.addBlob(item.digest, nil, optionalText(representation, hasRepresentation), extra, false), true
				binding := resolvedBinding{
					term:     leafRef{index: image.node},
					referent: referent{kind: referentBlob, algorithm: 1, digest: name.digest},
				}
				if !slices.Contains(out.bindings, binding) {
					out.bindings = append(out.bindings, binding)
				}
			}
		}
		out.images[item.digest] = image
		for _, declaration := range groups[item.digest] {
			place := recordLocation{declaration.location.segment, declaration.location.position}
			occurrence := image
			if !declaration.hasBody {
				occurrence.reference, occurrence.hasReference = blobRef{}, false
			}
			if _, seen := out.frames[place]; !seen {
				out.order = append(out.order, place)
			}
			out.frames[place] = append(out.frames[place], blobOccurrence{item.digest, occurrence})
		}
	}
	return out, nil
}

func optionalText(text string, held bool) *string {
	if !held {
		return nil
	}
	return &text
}

func blobText(fields map[string]legacyValue, key string) (string, bool) {
	value, held := fields[key]
	return string(value.data), held
}

// unitName is the BLAKE3 name of the octets of a unit, blob or value.
func unitName(data []byte) Digest {
	var digest Digest
	hasher := blake3.NewDeriveKey(unitContext)
	_, _ = hasher.Write(data)
	hasher.Sum(digest[:0])
	return digest
}
