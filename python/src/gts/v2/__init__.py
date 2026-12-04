# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""GTS v2 records, wire reading, and content folding."""

from ._certification_cms import Authority, CertificationTrust, OpenSSLVerification
from ._certification_wire import ArchiveHead, CertificationError, CertificationRefusal
from ._conversion_output import ConversionCapacity
from ._conversion_result import ConversionProof, Converted
from .budget import BudgetExhausted, BudgetRefusal, Cancelled, ReadCancelled, WorkBudget
from .certification import (
    CertificationLimits,
    CertificationResult,
    CertificationSigner,
    CertificationTime,
    append_certification,
    verify_certifications,
)
from .content import ContentCapacity, ContentRead, read_content
from .conversion import convert
from .conversion_fold import ConversionStop
from .frame import Frame, FrameError, decode_frame, encode_plain_frame
from .framing import GenerationField, ItemFramingError, generation_field, item_end
from .header import (
    DecodedHeader,
    Header,
    HeaderError,
    Lineage,
    decode_header,
    encode_header,
)
from .payload import PayloadBudget, PayloadCheck
from .reader import WireFrame, WireRead, WireSegment, read_wire
from .safe_extraction import (
    EntryMetadata,
    ExtractionEntry,
    ExtractionOperation,
    ExtractionPlan,
    ExtractionPolicy,
    ExtractionRefusal,
    PreflightResult,
    PublicationAuthority,
    PublicationPrimitives,
    PublicationSnapshot,
    check_publication,
    check_resolution_step,
    preflight_extraction,
)
from .secure_acceptance import (
    AcceptanceFinding,
    SecureAcceptancePolicy,
    SecureAcceptanceResult,
    encode_secure_acceptance,
    evaluate_secure_acceptance,
    secure_acceptance_checkpoint,
)

__all__ = [
    "BudgetExhausted",
    "BudgetRefusal",
    "Cancelled",
    "ReadCancelled",
    "WorkBudget",
    "ArchiveHead",
    "Authority",
    "CertificationError",
    "CertificationLimits",
    "CertificationRefusal",
    "CertificationResult",
    "CertificationSigner",
    "CertificationTime",
    "CertificationTrust",
    "OpenSSLVerification",
    "append_certification",
    "verify_certifications",
    "ContentCapacity",
    "ContentRead",
    "AcceptanceFinding",
    "ConversionCapacity",
    "ConversionProof",
    "ConversionStop",
    "Converted",
    "DecodedHeader",
    "EntryMetadata",
    "ExtractionEntry",
    "ExtractionOperation",
    "ExtractionPlan",
    "ExtractionPolicy",
    "ExtractionRefusal",
    "Frame",
    "FrameError",
    "GenerationField",
    "Header",
    "HeaderError",
    "ItemFramingError",
    "Lineage",
    "PayloadBudget",
    "PayloadCheck",
    "PreflightResult",
    "PublicationAuthority",
    "PublicationPrimitives",
    "PublicationSnapshot",
    "SecureAcceptancePolicy",
    "SecureAcceptanceResult",
    "WireFrame",
    "WireRead",
    "WireSegment",
    "convert",
    "check_publication",
    "check_resolution_step",
    "decode_frame",
    "decode_header",
    "encode_header",
    "encode_plain_frame",
    "encode_secure_acceptance",
    "evaluate_secure_acceptance",
    "generation_field",
    "item_end",
    "read_content",
    "read_wire",
    "preflight_extraction",
    "secure_acceptance_checkpoint",
]
