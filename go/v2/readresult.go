// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

// This file holds the typed records of the result of reading (P7 section 1.1) and
// the enumerations of P2 section 4.7 that they use. Every enumeration is a plain
// unsigned integer type, so a code outside the registry version of this engine is
// kept as read and never mapped to a label (P7 section 1.1, P7-3). Every `option(T)`
// of the records is a pointer, nil for absent. A variant is a struct with its tag
// and the fields of every variant, of which only the fields that its tag names are
// meaningful.
//
// Encode (readresult_encode.go) gives the deterministic encoding of these records, which
// the corpus records as the hexadecimal of each `read_result`.

// ReadersClaim is a value of readers_claim: the generations the reader reads.
type ReadersClaim uint64

// The values of readers_claim (P2).
const (
	ReadersSecondOnly     ReadersClaim = 1
	ReadersFirstAndSecond ReadersClaim = 2
)

// Access is a value of access: the way a reader obtains the bytes of its input (P7
// section 2).
type Access uint64

// The values of access (P2).
const (
	AccessWhole   Access = 1
	AccessForward Access = 2
	AccessSparse  Access = 3
)

// FileEnd is a value of file_end: where the bytes of a file end (P7 section 1.2).
type FileEnd uint64

// The values of file_end (P2).
const (
	EndAtAuthenticatedCommit FileEnd = 1
	EndAtValidCommit         FileEnd = 2
	EndAfterCommit           FileEnd = 3
	EndNoCommit              FileEnd = 4
	EndTorn                  FileEnd = 5
	EndUndelimitable         FileEnd = 6
	EndNotRead               FileEnd = 7
)

// IntegrityState is a value of integrity_state (P7 section 1.3).
type IntegrityState uint64

// The values of integrity_state (P2).
const (
	IntegrityIntact          IntegrityState = 1
	IntegrityIntactUnchecked IntegrityState = 2
	IntegrityDamaged         IntegrityState = 3
	IntegrityNotChecked      IntegrityState = 4
)

// AuthenticityState is a value of authenticity_state (P6 section 7).
type AuthenticityState uint64

// The values of authenticity_state (P2).
const (
	AuthenticityAuthenticated       AuthenticityState = 1
	AuthenticityPartlyAuthenticated AuthenticityState = 2
	AuthenticityUnauthenticated     AuthenticityState = 3
)

// LinkState is a value of link_state (P1, "The link check").
type LinkState uint64

// The values of link_state (P2).
const (
	LinkStateLinked LinkState = 1
	LinkStateHealed LinkState = 2
	LinkStateBroken LinkState = 3
)

// StoredState is a value of stored_state (P1, "The stored check").
type StoredState uint64

// The values of stored_state (P2).
const (
	StoredStateMatches  StoredState = 1
	StoredStateMismatch StoredState = 2
)

// ResyncReach is a value of resync_reach: how a resync opener was reached.
type ResyncReach uint64

// The values of resync_reach (P2).
const (
	ReachWalked  ResyncReach = 1
	ReachScanned ResyncReach = 2
)

// PastState is a value of past_state: the check of the bytes before a resync item.
type PastState uint64

// The values of past_state (P2).
const (
	PastAbsent     PastState = 1
	PastMatches    PastState = 2
	PastDiffers    PastState = 3
	PastNotChecked PastState = 4
)

// CanonicalCheck is a value of canonical_check (P7 section 4.6).
type CanonicalCheck uint64

// The values of canonical_check (P2).
const (
	CheckHeader        CanonicalCheck = 1
	CheckFrameSequence CanonicalCheck = 2
	CheckTerms         CanonicalCheck = 3
	CheckRows          CanonicalCheck = 4
	CheckValueRegion   CanonicalCheck = 5
	CheckBlobRegion    CanonicalCheck = 6
	CheckBindings      CanonicalCheck = 7
	CheckSuppression   CanonicalCheck = 8
	CheckCommit        CanonicalCheck = 9
	CheckIndex         CanonicalCheck = 10
	CheckLabelling     CanonicalCheck = 11
	CheckContentDigest CanonicalCheck = 12
)

// SignatureStatusCode is a value of signature_status (P2). The string type
// SignatureStatus is the form that the signature verifier returns.
type SignatureStatusCode uint64

// The values of signature_status (P2).
const (
	SignatureStatusValid      SignatureStatusCode = 1
	SignatureStatusInvalid    SignatureStatusCode = 2
	SignatureStatusUnverified SignatureStatusCode = 3
)

// UncheckedReason is a value of unchecked_reason: why a payload or a check was not
// run (P2).
type UncheckedReason uint64

// The values of unchecked_reason (P2).
const (
	UncheckedUnknownCodec     UncheckedReason = 1
	UncheckedExceedsCapacity  UncheckedReason = 2
	UncheckedLabellingRefused UncheckedReason = 3
	UncheckedEncoderNotHeld   UncheckedReason = 4
	UncheckedNotClaimed       UncheckedReason = 5
	UncheckedAccess           UncheckedReason = 6
	UncheckedReadFailed       UncheckedReason = 7
)

// OpaqueReason is a value of opaque_reason: why a frame is not folded (P2). Code 9 is
// the reason that registry version 2 adds for a sealed frame whose key is missing
// (P8).
type OpaqueReason uint64

// The values of opaque_reason (P2, P8).
const (
	OpaqueDamaged             OpaqueReason = 1
	OpaqueMalformed           OpaqueReason = 2
	OpaqueUnknownFrameType    OpaqueReason = 3
	OpaqueUnsupportedCritical OpaqueReason = 4
	OpaqueStopped             OpaqueReason = 5
	OpaqueChainBreak          OpaqueReason = 6
	OpaqueExceedsCapacity     OpaqueReason = 7
	OpaqueUnknownCodec        OpaqueReason = 8
	OpaqueMissingKey          OpaqueReason = 9
)

// Tags of the variants of P2 section 4.7.
const (
	// PayloadTagVerified, PayloadTagDamaged and PayloadTagUnchecked are the tags of
	// payload_state.
	PayloadTagVerified  uint64 = 1
	PayloadTagDamaged   uint64 = 2
	PayloadTagUnchecked uint64 = 3
	// FoldTagFolded, FoldTagNotContent and FoldTagOpaque are the tags of fold_state.
	FoldTagFolded     uint64 = 1
	FoldTagNotContent uint64 = 2
	FoldTagOpaque     uint64 = 3
	// RebuildTagVerified and its successors are the tags of rebuild_state.
	RebuildTagVerified   uint64 = 1
	RebuildTagIncomplete uint64 = 2
	RebuildTagRefused    uint64 = 3
	RebuildTagNotRun     uint64 = 4
	// CheckTagVerified, CheckTagUnchecked and CheckTagFailed are the tags of
	// check_state; the third is `differs` in storage_check_state.
	CheckTagVerified  uint64 = 1
	CheckTagUnchecked uint64 = 2
	CheckTagFailed    uint64 = 3
	// OpenerTagHeader and OpenerTagResync are the tags of opener.
	OpenerTagHeader uint64 = 1
	OpenerTagResync uint64 = 2
	// FileTagFirstGeneration and FileTagSecondGeneration are the tags of file_result.
	FileTagFirstGeneration  uint64 = 1
	FileTagSecondGeneration uint64 = 2
	// SubjectCodec to SubjectItemKind are the tags of subject_kind.
	SubjectCodec              uint64 = 1
	SubjectFrameType          uint64 = 2
	SubjectSignatureAlgorithm uint64 = 3
	SubjectProfile            uint64 = 4
	SubjectItemKind           uint64 = 5
)

// Subject is a subject_kind: the typed subject of a finding. Value is the code as
// read, which can lie outside the registry version of the reader. Check is the check
// of a profile subject (tag SubjectProfile): nil for profile_not_checked.
type Subject struct {
	Kind  uint64
	Value uint64
	Check *uint64
}

// ProfileChecks is a profile_checks record: a profile the reader implements and the
// number of its checks that it runs, checks 1 to Checks.
type ProfileChecks struct {
	Profile uint64
	Checks  uint64
}

// ReadFailure is a read of the input that fails: the offset and length of the bytes
// asked for (P7 section 3.1).
type ReadFailure struct {
	Offset uint64
	Length uint64
}

// Limits is the record limits of P7 section 1.1: the eight limits of the reader's own
// choosing that apply to an honoured hostile mark (P7 section 2.1). It has neither
// access, items_per_read nor cryptographic_units.
type Limits struct {
	StoredBytesPerFrame  uint64
	DecodedBytesPerFrame uint64
	LabellingUnits       uint64
	LabelledLines        uint64
	DecodedBytesPerRead  uint64
	RebuiltBytesPerRead  uint64
	FormedBytesPerRead   uint64
	LabelledBytesPerRead uint64
}

// ResultInputs is the record inputs of P6 section 3.3 as a result states it: each
// list a set, in ascending bytewise order of the encoding of its elements and
// without repeats (P7-38).
type ResultInputs struct {
	TrustedKeys []Digest
	HeldKeys    []HeldKey
}

// ReadResult is the read_result record of P7 section 1.1: the report of a read with
// the access whole. The fold stands beside it and is not a field of it.
type ReadResult struct {
	Readers         ReadersClaim
	RegistryVersion uint64
	Profiles        []ProfileChecks
	Capacity        ReadCapacity
	Marks           *Limits
	Inputs          ResultInputs
	File            FileResult
	// Nested is the nested_results list that the profile bundle delivers beside the
	// record (PF-bundle, section 4): one NestedResult for each nested file that the
	// read made, in the order of the nested reads. It is not a field of the record
	// and Encode does not write it; EncodeNestedResults does.
	Nested []NestedResult
	// strings is the evidence of the string index probe; nil below registry 3.
	strings *StringEvidence
}

// NestedResult is the nested_result record of PF-bundle section 4: the result of the
// nested read of one nested file, with the blob name and the depth at which it was read.
type NestedResult struct {
	Name   BlobName
	Depth  uint64
	Result ReadResult
}

// BlobName is the qualified name of a blob: the hash algorithm and the digest.
type BlobName struct {
	Algorithm uint64
	Digest    Digest
}

// Visibility is the visibility variant of P3 "The visible dataset and visibility":
// complete (VisibilityComplete) with UnauthenticatedSuppress, or incomplete with all
// three counts.
type Visibility struct {
	Complete                bool
	UnfoldedSuppress        uint64
	UnopenedSealed          uint64
	UnauthenticatedSuppress uint64
}

// FileResult is the file_result variant of P7 section 1.1. Tag is
// FileTagFirstGeneration, when only FirstGeneration is meaningful (the result of the
// first-generation reader, which this package does not define), or
// FileTagSecondGeneration.
type FileResult struct {
	Tag             uint64
	FirstGeneration []byte
	Segments        []SegmentResult
	Findings        []Finding
	ContentDigest   *Digest
	Visible         Visibility
	End             FileEnd
	LeftOut         uint64
}

// OpenerResult is the opener variant of a segment result: a header (Tag
// OpenerTagHeader, no other field) or a resync item (Tag OpenerTagResync).
type OpenerResult struct {
	Tag          uint64
	Reached      ResyncReach
	Displaced    bool
	Past         PastState
	MarksIgnored uint64
}

// CheckState is a check_state, or a storage_check_state when Tag is CheckTagFailed
// (which that enumeration names `differs`). Reason is meaningful for
// CheckTagUnchecked.
type CheckState struct {
	Tag    uint64
	Reason UncheckedReason
}

// CanonicalDifference is the record difference of P7 section 1.1: the first
// difference of a canonical claim.
type CanonicalDifference struct {
	Check        CanonicalCheck
	ItemPosition uint64
}

// CanonicalResult is the canonical_result record of P7 section 1.1.
type CanonicalResult struct {
	Claimed         bool
	Structure       CheckState
	Labelling       CheckState
	Storage         CheckState
	FirstDifference *CanonicalDifference
}

// SegmentResult is the segment_result record of P7 section 1.1.
type SegmentResult struct {
	Ordinal             uint64
	Offset              uint64
	Length              uint64
	Opener              OpenerResult
	HeaderIdentifier    *Digest
	RegistryVersion     *uint64
	HashAlgorithm       *uint64
	Profile             *uint64
	Integrity           IntegrityState
	Authenticity        AuthenticityState
	AnchoredFrames      uint64
	CommittedFrames     uint64
	AuthenticatedFrames uint64
	TransparentFrames   []uint64
	Canonical           CanonicalResult
	ContentDigest       *Digest
	Frames              []FrameResult
	Findings            []Finding
	// Publication is the commit identifier of the segment's verified publication
	// close (P1 section 2.6a, P10 section 5), or nil. It is not a field of the
	// record and Encode does not write it.
	Publication *Digest
}

// PayloadRecord is a payload_state: Tag is PayloadTagVerified, PayloadTagDamaged or
// PayloadTagUnchecked, the last with Reason.
type PayloadRecord struct {
	Tag    uint64
	Reason UncheckedReason
}

// FoldRecord is a fold_state: Tag is FoldTagFolded, FoldTagNotContent or
// FoldTagOpaque, the last with Reason.
type FoldRecord struct {
	Tag    uint64
	Reason OpaqueReason
}

// RebuildState is a rebuild_state: Tag is one of the RebuildTag values, and Reason
// (chunk, blob_length or blob_digest) is meaningful for RebuildTagIncomplete.
type RebuildState struct {
	Tag    uint64
	Reason FindingReason
}

// RebuildResult is the rebuild_result record of P7 section 1.1: the outcome of one
// declaration that the rebuild of P4 charges. Member is the index in the directory of
// a pack member, nil for the declaration of a frame.
type RebuildResult struct {
	Member *uint64
	State  RebuildState
}

// SignatureOutcome is the signature_result record of P6 section 6.1. Reason is zero
// (absent) for a valid signature.
type SignatureOutcome struct {
	Status        SignatureStatusCode
	Reason        FindingReason
	Algorithm     uint64
	KeyID         Digest
	CoverageFirst uint64
	CoverageEnd   uint64
	Authenticated bool
}

// FrameResult is the frame_result record of P7 section 1.1.
type FrameResult struct {
	Position   uint64
	Offset     uint64
	Length     uint64
	FrameType  *uint64
	Link       LinkState
	Payload    PayloadRecord
	Stored     *StoredState
	Signatures []SignatureOutcome
	Fold       FoldRecord
	Rebuilds   []RebuildResult
	Findings   []Finding
	// refusedBeforeContent is true when a check before the content phase gave the frame its
	// malformed_value. The result of a forward read withdraws any later one at P8-28.
	refusedBeforeContent bool
}
