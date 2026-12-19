// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// Encode returns the deterministic CBOR encoding of the read_result record (P7
// section 1.1, P1): a definite array of seven fields, each unsigned integer in its
// shortest form, with an option written [1] for absent and [2, v] for present.
// Encode writes the record as it holds it and does not judge it: a variant tag or an
// ordering that a caller got wrong is written as given. ReadWhole produces records with canonical input sets.
func (r ReadResult) Encode() []byte {
	out := arrayHead(7)
	out = appendUint(out, uint64(r.Readers))
	out = appendUint(out, r.RegistryVersion)
	out = appendList(out, r.Profiles, func(out []byte, p ProfileChecks) []byte {
		return appendUint(appendUint(append(out, arrayHead(2)...), p.Profile), p.Checks)
	})
	out = r.Capacity.appendRecord(out)
	out = appendOption(out, r.Marks, recordOf[Limits])
	out = r.Inputs.appendRecord(out)
	return r.File.appendRecord(out)
}

// EncodeNestedResults is the canonical encoding of the list nested_results that stands
// beside the record (PF-bundle section 4): [name, depth, read_result] for each element of
// Nested, in its order.
func (r ReadResult) EncodeNestedResults() []byte {
	return appendList(nil, r.Nested, func(out []byte, n NestedResult) []byte {
		out = append(append(out, arrayHead(3)...), nameEncoding(blobRef{algorithm: n.Name.Algorithm, digest: n.Name.Digest})...)
		return append(appendUint(out, n.Depth), n.Result.Encode()...)
	})
}

// appendList appends a definite array of the encodings of the elements.
func appendList[T any](out []byte, list []T, element func([]byte, T) []byte) []byte {
	out = append(out, arrayHead(uint64(len(list)))...)
	for _, item := range list {
		out = element(out, item)
	}
	return out
}

// appendOption appends an option(T): [1] for a nil pointer, [2, value] otherwise.
func appendOption[T any](out []byte, value *T, element func([]byte, T) []byte) []byte {
	if value == nil {
		return appendUint(append(out, arrayHead(1)...), 1)
	}
	return element(appendUint(append(out, arrayHead(2)...), 2), *value)
}

// appendBool appends the CBOR simple value false or true.
func appendBool(out []byte, value bool) []byte {
	if value {
		return append(out, 0xf5)
	}
	return append(out, 0xf4)
}

func appendDigest(out []byte, digest Digest) []byte { return appendBytes(out, digest[:]) }

func appendUintOption(out []byte, value *uint64) []byte {
	return appendOption(out, value, appendUint)
}

func appendDigestOption(out []byte, value *Digest) []byte {
	return appendOption(out, value, appendDigest)
}

func (c ReadCapacity) appendRecord(out []byte) []byte {
	out = append(out, arrayHead(11)...)
	for _, value := range [...]uint64{
		c.StoredBytesPerFrame, c.DecodedBytesPerFrame, c.LabellingUnits, c.CryptographicUnits,
		c.LabelledLines, c.DecodedBytesPerRead, c.ItemsPerRead, c.RebuiltBytesPerRead,
		c.FormedBytesPerRead, c.LabelledBytesPerRead, uint64(c.Access),
	} {
		out = appendUint(out, value)
	}
	return out
}

func (l Limits) appendRecord(out []byte) []byte {
	out = append(out, arrayHead(8)...)
	for _, value := range [...]uint64{
		l.StoredBytesPerFrame, l.DecodedBytesPerFrame, l.LabellingUnits, l.LabelledLines,
		l.DecodedBytesPerRead, l.RebuiltBytesPerRead, l.FormedBytesPerRead, l.LabelledBytesPerRead,
	} {
		out = appendUint(out, value)
	}
	return out
}

func (i ResultInputs) appendRecord(out []byte) []byte {
	out = append(out, arrayHead(2)...)
	out = appendList(out, i.TrustedKeys, appendDigest)
	return appendList(out, i.HeldKeys, func(out []byte, key HeldKey) []byte {
		return append(out, encodeHeld(key)...)
	})
}

func (v Visibility) appendRecord(out []byte) []byte {
	if v.Complete {
		return appendUint(appendUint(append(out, arrayHead(2)...), 1), v.UnauthenticatedSuppress)
	}
	out = appendUint(append(out, arrayHead(4)...), 2)
	out = appendUint(out, v.UnfoldedSuppress)
	out = appendUint(out, v.UnopenedSealed)
	return appendUint(out, v.UnauthenticatedSuppress)
}

func (f FileResult) appendRecord(out []byte) []byte {
	if f.Tag == FileTagFirstGeneration {
		return appendBytes(appendUint(append(out, arrayHead(2)...), f.Tag), f.FirstGeneration)
	}
	out = appendUint(append(out, arrayHead(7)...), f.Tag)
	out = appendList(out, f.Segments, recordOf[SegmentResult])
	out = appendList(out, f.Findings, recordOf[Finding])
	out = appendDigestOption(out, f.ContentDigest)
	out = f.Visible.appendRecord(out)
	out = appendUint(out, uint64(f.End))
	return appendUint(out, f.LeftOut)
}

func (o OpenerResult) appendRecord(out []byte) []byte {
	if o.Tag == OpenerTagHeader {
		return appendUint(append(out, arrayHead(1)...), o.Tag)
	}
	out = appendUint(append(out, arrayHead(5)...), o.Tag)
	out = appendUint(out, uint64(o.Reached))
	out = appendBool(out, o.Displaced)
	out = appendUint(out, uint64(o.Past))
	return appendUint(out, o.MarksIgnored)
}

// appendVariant appends a variant whose tag has no field, or one enumeration field
// when withReason is true.
func appendVariant(out []byte, tag uint64, withReason bool, reason uint64) []byte {
	if withReason {
		return appendUint(appendUint(append(out, arrayHead(2)...), tag), reason)
	}
	return appendUint(append(out, arrayHead(1)...), tag)
}

func (c CheckState) appendRecord(out []byte) []byte {
	return appendVariant(out, c.Tag, c.Tag == CheckTagUnchecked, uint64(c.Reason))
}

func (d CanonicalDifference) appendRecord(out []byte) []byte {
	return appendUint(appendUint(append(out, arrayHead(2)...), uint64(d.Check)), d.ItemPosition)
}

func (c CanonicalResult) appendRecord(out []byte) []byte {
	out = append(out, arrayHead(5)...)
	out = appendBool(out, c.Claimed)
	out = c.Structure.appendRecord(out)
	out = c.Labelling.appendRecord(out)
	out = c.Storage.appendRecord(out)
	return appendOption(out, c.FirstDifference, recordOf[CanonicalDifference])
}

func (s SegmentResult) appendRecord(out []byte) []byte {
	out = append(out, arrayHead(18)...)
	out = appendUint(out, s.Ordinal)
	out = appendUint(out, s.Offset)
	out = appendUint(out, s.Length)
	out = s.Opener.appendRecord(out)
	out = appendDigestOption(out, s.HeaderIdentifier)
	out = appendUintOption(out, s.RegistryVersion)
	out = appendUintOption(out, s.HashAlgorithm)
	out = appendUintOption(out, s.Profile)
	out = appendUint(out, uint64(s.Integrity))
	out = appendUint(out, uint64(s.Authenticity))
	out = appendUint(out, s.AnchoredFrames)
	out = appendUint(out, s.CommittedFrames)
	out = appendUint(out, s.AuthenticatedFrames)
	out = appendList(out, s.TransparentFrames, appendUint)
	out = s.Canonical.appendRecord(out)
	out = appendDigestOption(out, s.ContentDigest)
	out = appendList(out, s.Frames, recordOf[FrameResult])
	return appendList(out, s.Findings, recordOf[Finding])
}

func (s SignatureOutcome) appendRecord(out []byte) []byte {
	out = append(out, arrayHead(7)...)
	out = appendUint(out, uint64(s.Status))
	out = appendReasonOption(out, s.Reason)
	out = appendUint(out, s.Algorithm)
	out = appendDigest(out, s.KeyID)
	out = appendUint(out, s.CoverageFirst)
	out = appendUint(out, s.CoverageEnd)
	return appendBool(out, s.Authenticated)
}

func (r RebuildResult) appendRecord(out []byte) []byte {
	out = append(out, arrayHead(2)...)
	out = appendUintOption(out, r.Member)
	return appendVariant(out, r.State.Tag, r.State.Tag == RebuildTagIncomplete, uint64(r.State.Reason))
}

func (f FrameResult) appendRecord(out []byte) []byte {
	out = append(out, arrayHead(11)...)
	out = appendUint(out, f.Position)
	out = appendUint(out, f.Offset)
	out = appendUint(out, f.Length)
	out = appendUintOption(out, f.FrameType)
	out = appendUint(out, uint64(f.Link))
	out = appendVariant(out, f.Payload.Tag, f.Payload.Tag == PayloadTagUnchecked, uint64(f.Payload.Reason))
	out = appendOption(out, f.Stored, func(out []byte, state StoredState) []byte {
		return appendUint(out, uint64(state))
	})
	out = appendList(out, f.Signatures, recordOf[SignatureOutcome])
	out = appendVariant(out, f.Fold.Tag, f.Fold.Tag == FoldTagOpaque, uint64(f.Fold.Reason))
	out = appendList(out, f.Rebuilds, recordOf[RebuildResult])
	return appendList(out, f.Findings, recordOf[Finding])
}

// appendReasonOption appends option(enum(reason)); zero is absent.
func appendReasonOption(out []byte, reason FindingReason) []byte {
	if reason == 0 {
		return appendUint(append(out, arrayHead(1)...), 1)
	}
	return appendUint(appendUint(append(out, arrayHead(2)...), 2), uint64(reason))
}

func (s Subject) appendRecord(out []byte) []byte {
	if s.Kind != SubjectProfile {
		return appendUint(appendUint(append(out, arrayHead(2)...), s.Kind), s.Value)
	}
	out = appendUint(append(out, arrayHead(3)...), s.Kind)
	out = appendUint(out, s.Value)
	return appendUintOption(out, s.Check)
}

func (f Finding) appendRecord(out []byte) []byte {
	out = append(out, arrayHead(7)...)
	out = appendUint(out, uint64(f.Code))
	out = appendReasonOption(out, f.Reason)
	out = appendOption(out, f.Subject, recordOf[Subject])
	out = appendUintOption(out, f.Position)
	out = appendUintOption(out, f.Offset)
	out = appendUintOption(out, f.Length)
	return appendUintOption(out, f.Count)
}

// Encode returns the deterministic encoding of the finding record of P7 section 1.1.
func (f Finding) Encode() []byte { return f.appendRecord(nil) }

// recordOf adapts a record's appendRecord method to the element form of appendList
// and appendOption.
func recordOf[T interface{ appendRecord([]byte) []byte }](out []byte, value T) []byte {
	return value.appendRecord(out)
}

func encodeHeld(key HeldKey) []byte {
	out := appendBytes(arrayHead(3), key.KeyID[:])
	out = appendUint(out, key.Algorithm)
	return appendBytes(out, key.PublicKey)
}
