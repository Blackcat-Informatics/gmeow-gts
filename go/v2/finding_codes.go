// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import "strconv"

// The finding codes of P2 section 5.1 and P8 section 3.4. FindingExceedsCapacity,
// FindingSegmentKeyMissing, FindingUnwrapFailed, FindingKeyConflict and
// FindingSealFailed are declared with the sealed-frame reader.
const (
	FindingEmptyInput                 FindingCode = 1
	FindingNotThisFormat              FindingCode = 2
	FindingUnsupportedGeneration      FindingCode = 3
	FindingUnsupportedRegistryVersion FindingCode = 4
	FindingUnknownEnumerationValue    FindingCode = 5
	FindingUnsupportedCritical        FindingCode = 6
	FindingMalformedValue             FindingCode = 7
	FindingUndelimitableInput         FindingCode = 8
	FindingTornTail                   FindingCode = 9
	FindingReadFailed                 FindingCode = 10
	FindingChainBreak                 FindingCode = 11
	FindingHealedLink                 FindingCode = 12
	FindingDamagedFrame               FindingCode = 13
	FindingStoredCheckMismatch        FindingCode = 14
	FindingCommitCountMismatch        FindingCode = 15
	FindingCommitRootMismatch         FindingCode = 16
	FindingUncommittedTail            FindingCode = 17
	FindingIndexClaimFailed           FindingCode = 18
	FindingMissingDependency          FindingCode = 19
	FindingDeclaredOrderViolated      FindingCode = 21
	FindingForwardReference           FindingCode = 22
	FindingPositionConstraint         FindingCode = 23
	FindingIllFormedTerm              FindingCode = 24
	FindingOpaqueTerm                 FindingCode = 25
	FindingLabellingRefused           FindingCode = 26
	FindingCanonicalViolated          FindingCode = 27
	FindingSuppressionUnmatched       FindingCode = 28
	FindingBindingUnanchored          FindingCode = 29
	FindingParityDamaged              FindingCode = 30
	FindingParityMismatch             FindingCode = 31
	FindingParityUnexplained          FindingCode = 32
	FindingParityStale                FindingCode = 33
	FindingRepairFailed               FindingCode = 34
	FindingRepaired                   FindingCode = 35
	FindingUnprotectedTail            FindingCode = 36
	FindingProofMalformed             FindingCode = 37
	FindingProofFailed                FindingCode = 38
	FindingProofHolds                 FindingCode = 39
	FindingSignatureInvalid           FindingCode = 40
	FindingSignatureUnverified        FindingCode = 41
	FindingLineageBegins              FindingCode = 42
	FindingLineageMismatch            FindingCode = 43
	FindingUnreferencedUnit           FindingCode = 44
	FindingConflictingDeclaration     FindingCode = 45
	FindingProfileViolation           FindingCode = 46
	FindingConversionStopped          FindingCode = 47
	FindingProfileNotChecked          FindingCode = 48
)

var findingCodeNames = map[FindingCode]string{
	1:  "empty_input",
	2:  "not_this_format",
	3:  "unsupported_generation",
	4:  "unsupported_registry_version",
	5:  "unknown_enumeration_value",
	6:  "unsupported_critical",
	7:  "malformed_value",
	8:  "undelimitable_input",
	9:  "torn_tail",
	10: "read_failed",
	11: "chain_break",
	12: "healed_link",
	13: "damaged_frame",
	14: "stored_check_mismatch",
	15: "commit_count_mismatch",
	16: "commit_root_mismatch",
	17: "uncommitted_tail",
	18: "index_claim_failed",
	19: "missing_dependency",
	20: "exceeds_capacity",
	21: "declared_order_violated",
	22: "forward_reference",
	23: "position_constraint",
	24: "ill_formed_term",
	25: "opaque_term",
	26: "labelling_refused",
	27: "canonical_violated",
	28: "suppression_unmatched",
	29: "binding_unanchored",
	30: "parity_damaged",
	31: "parity_mismatch",
	32: "parity_unexplained",
	33: "parity_stale",
	34: "repair_failed",
	35: "repaired",
	36: "unprotected_tail",
	37: "proof_malformed",
	38: "proof_failed",
	39: "proof_holds",
	40: "signature_invalid",
	41: "signature_unverified",
	42: "lineage_begins",
	43: "lineage_mismatch",
	44: "unreferenced_unit",
	45: "conflicting_declaration",
	46: "profile_violation",
	47: "conversion_stopped",
	48: "profile_not_checked",
	49: "segment_key_not_held",
	50: "unwrap_failed",
	51: "key_conflict",
	52: "seal_failed",
}

// String is the label of the code in P2, or its number for a code outside the
// registry that this engine implements.
func (c FindingCode) String() string {
	if name, ok := findingCodeNames[c]; ok {
		return name
	}
	return strconv.FormatUint(uint64(c), 10)
}

// The reasons of P2 section 6.1 and P8 section 3.5. The P8 reasons ReasonFailedOpenings,
// ReasonAEAD and ReasonCommitment are declared with the sealed-frame reader.
const (
	ReasonUnknownCodec               FindingReason = 1
	ReasonUnknownFrameType           FindingReason = 2
	ReasonNotDeterministic           FindingReason = 3
	ReasonWrongType                  FindingReason = 4
	ReasonWrongLength                FindingReason = 5
	ReasonOutOfRange                 FindingReason = 6
	ReasonUnregisteredValue          FindingReason = 7
	ReasonUnorderedOrRepeated        FindingReason = 8
	ReasonInconsistentCounts         FindingReason = 9
	ReasonForbiddenCombination       FindingReason = 10
	ReasonCodecConstraint            FindingReason = 11
	ReasonPayloadDigest              FindingReason = 12
	ReasonDecodedLength              FindingReason = 13
	ReasonBlobLength                 FindingReason = 14
	ReasonBlobDigest                 FindingReason = 15
	ReasonDecodeFailed               FindingReason = 16
	ReasonIndexHead                  FindingReason = 17
	ReasonIndexRoot                  FindingReason = 18
	ReasonIndexOffsets               FindingReason = 19
	ReasonIndexDigest                FindingReason = 20
	ReasonIndexMembers               FindingReason = 21
	ReasonIndexDirectory             FindingReason = 22
	ReasonIndexLocator               FindingReason = 23
	ReasonChunk                      FindingReason = 24
	ReasonTerm                       FindingReason = 25
	ReasonValue                      FindingReason = 26
	ReasonBlob                       FindingReason = 27
	ReasonFrame                      FindingReason = 28
	ReasonState                      FindingReason = 29
	ReasonDecodedSize                FindingReason = 30
	ReasonStoredSize                 FindingReason = 31
	ReasonRefusalWidth               FindingReason = 32
	ReasonRefusalLimit               FindingReason = 33
	ReasonQuad                       FindingReason = 34
	ReasonReifier                    FindingReason = 35
	ReasonGraph                      FindingReason = 36
	ReasonReifierBinding             FindingReason = 37
	ReasonAnnotation                 FindingReason = 38
	ReasonBinding                    FindingReason = 39
	ReasonData                       FindingReason = 40
	ReasonParity                     FindingReason = 41
	ReasonTooManyErasures            FindingReason = 42
	ReasonVerifyFailed               FindingReason = 43
	ReasonCount                      FindingReason = 44
	ReasonLength                     FindingReason = 45
	ReasonOrder                      FindingReason = 46
	ReasonInclusion                  FindingReason = 47
	ReasonConsistencyOldRoot         FindingReason = 48
	ReasonConsistencyNewRoot         FindingReason = 49
	ReasonConsistencyDiverged        FindingReason = 50
	ReasonRange                      FindingReason = 51
	ReasonConsistency                FindingReason = 52
	ReasonUnknownSignatureAlgorithm  FindingReason = 53
	ReasonKeyNotHeldCode             FindingReason = 54
	ReasonHead                       FindingReason = 55
	ReasonOrdinal                    FindingReason = 56
	ReasonKeyMismatchCode            FindingReason = 57
	ReasonValueLengthCode            FindingReason = 58
	ReasonNonCanonicalScalarCode     FindingReason = 59
	ReasonSmallOrderKeyCode          FindingReason = 60
	ReasonSmallOrderNonceCode        FindingReason = 61
	ReasonEquationFailedCode         FindingReason = 62
	ReasonCompositeClassicalFailed   FindingReason = 63
	ReasonCompositePostQuantumFailed FindingReason = 64
	ReasonHeader                     FindingReason = 65
	ReasonFrameSequence              FindingReason = 66
	ReasonTerms                      FindingReason = 67
	ReasonRows                       FindingReason = 68
	ReasonValueRegion                FindingReason = 69
	ReasonBlobRegion                 FindingReason = 70
	ReasonBindings                   FindingReason = 71
	ReasonSuppression                FindingReason = 72
	ReasonCommit                     FindingReason = 73
	ReasonIndex                      FindingReason = 74
	ReasonLabelling                  FindingReason = 75
	ReasonContentDigest              FindingReason = 76
	ReasonSourceDamaged              FindingReason = 77
	ReasonSourceNotDecodable         FindingReason = 78
	ReasonUnrepresentableTerm        FindingReason = 79
	ReasonUnrepresentableFrame       FindingReason = 80
	ReasonSourceNotDeterministic     FindingReason = 81
	ReasonSourceExceedsCapacity      FindingReason = 82
	ReasonContentMismatch            FindingReason = 83
	ReasonUnknownItemKind            FindingReason = 84
	ReasonRefusalSize                FindingReason = 85
	ReasonTotalDecoded               FindingReason = 86
	ReasonItemCount                  FindingReason = 87
	ReasonStateUnavailable           FindingReason = 88
	ReasonTotalRebuilt               FindingReason = 89
	ReasonTotalFormed                FindingReason = 90
	ReasonRefusalWeight              FindingReason = 91
	ReasonRefusalTermNode            FindingReason = 92
	ReasonPadding                    FindingReason = 93
	ReasonSealedOrdinal              FindingReason = 94
	ReasonSealedMembers              FindingReason = 95
	ReasonSnapshotLocator            FindingReason = 99
	ReasonNestingDepth               FindingReason = 100
	ReasonReferenceTarget            FindingReason = 103
	ReasonSummaryRange               FindingReason = 101
	ReasonSummaryMembership          FindingReason = 102
	ReasonStringIndex                FindingReason = 104
	ReasonSourceIndex                FindingReason = 105
)

var findingReasonNames = map[FindingReason]string{
	ReasonSnapshotLocator:   "snapshot_locator",
	ReasonNestingDepth:      "nesting_depth",
	ReasonReferenceTarget:   "reference_target",
	ReasonStringIndex:       "string_index",
	ReasonSummaryRange:      "summary_range",
	ReasonSummaryMembership: "summary_membership",
	ReasonSourceIndex:       "source_index",
	1:                       "unknown_codec",
	2:                       "unknown_frame_type",
	3:                       "not_deterministic",
	4:                       "wrong_type",
	5:                       "wrong_length",
	6:                       "out_of_range",
	7:                       "unregistered_value",
	8:                       "unordered_or_repeated",
	9:                       "inconsistent_counts",
	10:                      "forbidden_combination",
	11:                      "codec_constraint",
	12:                      "payload_digest",
	13:                      "decoded_length",
	14:                      "blob_length",
	15:                      "blob_digest",
	16:                      "decode_failed",
	17:                      "index_head",
	18:                      "index_root",
	19:                      "index_offsets",
	20:                      "index_digest",
	21:                      "index_members",
	22:                      "index_directory",
	23:                      "index_locator",
	24:                      "chunk",
	25:                      "term",
	26:                      "value",
	27:                      "blob",
	28:                      "frame",
	29:                      "state",
	30:                      "decoded_size",
	31:                      "stored_size",
	32:                      "refusal_width",
	33:                      "refusal_limit",
	34:                      "quad",
	35:                      "reifier",
	36:                      "graph",
	37:                      "reifier_binding",
	38:                      "annotation",
	39:                      "binding",
	40:                      "data",
	41:                      "parity",
	42:                      "too_many_erasures",
	43:                      "verify_failed",
	44:                      "count",
	45:                      "length",
	46:                      "order",
	47:                      "inclusion",
	48:                      "consistency_old_root",
	49:                      "consistency_new_root",
	50:                      "consistency_diverged",
	51:                      "range",
	52:                      "consistency",
	53:                      "unknown_signature_algorithm",
	54:                      "key_not_held",
	55:                      "head",
	56:                      "ordinal",
	57:                      "key_mismatch",
	58:                      "value_length",
	59:                      "non_canonical_scalar",
	60:                      "small_order_key",
	61:                      "small_order_nonce",
	62:                      "equation_failed",
	63:                      "composite_classical_failed",
	64:                      "composite_post_quantum_failed",
	65:                      "header",
	66:                      "frame_sequence",
	67:                      "terms",
	68:                      "rows",
	69:                      "value_region",
	70:                      "blob_region",
	71:                      "bindings",
	72:                      "suppression",
	73:                      "commit",
	74:                      "index",
	75:                      "labelling",
	76:                      "content_digest",
	77:                      "source_damaged",
	78:                      "source_not_decodable",
	79:                      "unrepresentable_term",
	80:                      "unrepresentable_frame",
	81:                      "source_not_deterministic",
	82:                      "source_exceeds_capacity",
	83:                      "content_mismatch",
	84:                      "unknown_item_kind",
	85:                      "refusal_size",
	86:                      "total_decoded",
	87:                      "item_count",
	88:                      "state_unavailable",
	89:                      "total_rebuilt",
	90:                      "total_formed",
	91:                      "refusal_weight",
	92:                      "refusal_term_node",
	93:                      "padding",
	94:                      "sealed_ordinal",
	95:                      "sealed_members",
	96:                      "failed_openings",
	97:                      "aead",
	98:                      "commitment",
}

// String is the label of the reason in P2, or its number for a reason outside the
// registry that this engine implements.
func (r FindingReason) String() string {
	if name, ok := findingReasonNames[r]; ok {
		return name
	}
	return strconv.FormatUint(uint64(r), 10)
}
