// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// finishNested makes the result of each nested read once every nested read of the outer
// read has been made, so that the findings of checks 4 and 5 of each are those that the
// tree gives (PF-bundle, section 4). outer is the result of the outer read: a nested
// read states the registry version, the profiles, the marks and the inputs of the outer
// read, with the capacity that its own read ran with.
func (b *resultBuild) finishNested(outer ReadResult) []NestedResult {
	if b.tree == nil {
		return nil
	}
	var nested []NestedResult
	for _, name := range b.tree.order {
		read := b.tree.reads[name]
		if read.build == nil {
			continue
		}
		read.build.tree, read.build.profiled = b.tree, nil
		result := outer
		result.Nested = nil
		result.Capacity, result.Inputs = read.capacity, canonicalInputs(read.build.inputs)
		result.File = read.build.file()
		nested = append(nested, NestedResult{
			Name: BlobName{name.algorithm, name.digest}, Depth: uint64(read.depth), Result: result,
		})
	}
	return nested
}

// EncodeNestedResults writes the list nested_results of PF-bundle section 4:
// [name: qualified_name, depth: uint, result: read_result] for each nested read.
func EncodeNestedResults(list []NestedResult) []byte {
	return appendList(nil, list, func(out []byte, n NestedResult) []byte {
		out = append(out, arrayHead(3)...)
		out = append(out, nameEncoding(blobRef{n.Name.Algorithm, n.Name.Digest})...)
		out = appendUint(out, n.Depth)
		return append(out, n.Result.Encode()...)
	})
}
