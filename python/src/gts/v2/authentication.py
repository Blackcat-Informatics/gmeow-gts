# SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
# SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
"""P6 coverage and authentication over checked v2 frame links and commits."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from .budget import WorkBudget
from .frame import Signature
from .link import FrameLink
from .signatures import SignatureOutcome, SignatureVerifier

type Authenticity = Literal["authenticated", "partly_authenticated", "unauthenticated"]


@dataclass(frozen=True, slots=True)
class AuthenticationFrame:
    position: int
    frame_type: int | None
    link: FrameLink
    signatures: tuple[Signature, ...] = ()
    transparent: bool = False
    detached: bool = False
    valid_commit: bool = False
    accelerator: bool = False


@dataclass(frozen=True, slots=True)
class SignatureResult:
    outcome: SignatureOutcome
    algorithm: int
    key_id: bytes
    coverage_first: int
    coverage_end: int
    authenticated: bool


@dataclass(frozen=True, slots=True)
class SegmentAuthentication:
    signatures: tuple[tuple[int, tuple[SignatureResult, ...]], ...]
    authenticated_positions: frozenset[int]
    authenticated_frames: int
    authenticity: Authenticity


def authenticate_segment(
    opener: bytes,
    frames: Iterable[AuthenticationFrame],
    verifier: SignatureVerifier,
    budget: WorkBudget | None = None,
) -> SegmentAuthentication:
    """Judge frame signatures and compute authentication in one segment.

    Supply frames in item order, including broken ordinary links. Commit
    validity is the P5 count, root, grammar, and link verdict. Registry versions
    held here retire no hash or signature algorithm.
    """
    state = SegmentAuthenticator(opener, verifier, budget)
    for frame in frames:
        state.observe(frame)
    return state.finish()


class SegmentAuthenticator:
    """Verify frames at their P7 event and retain coverage until the segment closes."""

    def __init__(
        self, opener: bytes, verifier: SignatureVerifier, budget: WorkBudget | None
    ) -> None:
        self.opener = opener
        self.verifier = verifier
        self.budget = budget
        self.signature_results: list[tuple[int, tuple[SignatureResult, ...]]] = []
        self.ordinary: list[tuple[AuthenticationFrame, int]] = []
        self.run_ends: dict[int, int] = {}
        self.run_first = 0
        self.last_commit = -1

    def observe(
        self,
        frame: AuthenticationFrame,
        outcomes: tuple[SignatureOutcome, ...] | None = None,
    ) -> None:
        if frame.transparent:
            return
        position = len(self.ordinary)
        identifier = frame.link.effective_identifier
        if identifier is None:
            self.run_first = position
            return
        holds = frame.link.state != "broken"
        if frame.detached:
            self.run_first = position
        self.ordinary.append((frame, self.run_first))
        results: list[SignatureResult] = []
        for index, signature in enumerate(frame.signatures):
            outcome = (
                self.verifier.verify(signature, self.opener, identifier, self.budget)
                if outcomes is None
                else outcomes[index]
            )
            covered = holds and outcome.status == "valid"
            trusted = covered and self.verifier.trusts(signature.key_id)
            authenticated = trusted and (frame.frame_type != 14 or frame.valid_commit)
            results.append(
                SignatureResult(
                    outcome,
                    signature.algorithm,
                    signature.key_id,
                    self.run_first if covered else position,
                    position + 1 if covered else position,
                    authenticated,
                )
            )
            if authenticated:
                if frame.frame_type == 14:
                    self.last_commit = position
                else:
                    self.run_ends[self.run_first] = position + 1
        if results:
            self.signature_results.append((frame.position, tuple(results)))
        if not holds:
            self.run_first = position + 1

    def finish(self) -> SegmentAuthentication:
        authenticated_positions: set[int] = set()
        counted = authenticated_frames = 0
        for position, (frame, start) in enumerate(self.ordinary):
            authenticated = frame.link.state != "broken" and (
                position <= self.last_commit or position < self.run_ends.get(start, 0)
            )
            if authenticated:
                authenticated_positions.add(frame.position)
            if not frame.accelerator:
                counted += 1
                authenticated_frames += authenticated
        authenticity: Authenticity = "unauthenticated"
        if authenticated_frames:
            authenticity = (
                "authenticated"
                if counted == authenticated_frames
                else "partly_authenticated"
            )
        return SegmentAuthentication(
            tuple(self.signature_results),
            frozenset(authenticated_positions),
            authenticated_frames,
            authenticity,
        )
