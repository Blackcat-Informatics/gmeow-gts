// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! Ordinary signature coverage and frame authentication under the final links (P6 section 7).

use super::{
    frame::{is_closing_index, COMMIT},
    reader::{LinkState, WireSegment},
    signature::SignatureStatus,
    signature_work::WireVerifier,
};

/// The P6 authenticity of a segment's ordinary frames other than index frames and, from registry
/// version 3, structural index frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authenticity {
    /// Every counted frame is authenticated and at least one exists.
    Authenticated,
    /// Some counted frames are authenticated and others are not.
    PartlyAuthenticated,
    /// No counted frame is authenticated.
    Unauthenticated,
}

impl WireSegment<'_> {
    /// Decide the authentication of the ordinary frames of the segment for a reader that holds
    /// the registry version `reader`.
    pub(super) fn finish_authentication(&mut self, verifier: &WireVerifier<'_, '_>, reader: u64) {
        let known = self.opener.state().0.min(reader);
        let mut valid_commits = self
            .commits
            .as_ref()
            .ok()
            .into_iter()
            .flat_map(|report| &report.checks)
            .filter(|check| check.valid)
            .map(|check| check.position)
            .peekable();
        let mut latest_signed_commit = None;
        let mut ordinary = 0;
        let mut run_first = 0;
        for frame in &mut self.frames {
            let valid_commit = valid_commits.next_if_eq(&frame.position).is_some();
            if frame.transparent {
                continue;
            }
            if frame.link.effective_identifier.is_none() {
                run_first = ordinary;
                continue;
            }
            if frame.detached {
                run_first = ordinary;
            }
            let linked = frame.link.state != LinkState::Broken;
            let eligible = frame.frame_type != Some(COMMIT) || valid_commit;
            for signature in &mut frame.signatures {
                if linked && signature.status == SignatureStatus::Valid {
                    signature.coverage_first = run_first;
                    signature.coverage_end = ordinary + 1;
                    // The performed ordinary signature and segment hash have no retirement.
                    signature.authenticated = eligible && verifier.trusts(&signature.key_id);
                    if valid_commit && signature.authenticated {
                        latest_signed_commit = Some(frame.position);
                    }
                } else {
                    signature.coverage_first = ordinary;
                    signature.coverage_end = ordinary;
                }
            }
            ordinary += 1;
            if !linked {
                run_first = ordinary;
            }
        }

        // Walk backwards once. Each authenticating signature contributes its interval
        // to earlier positions. A signed commit also binds earlier linked identifiers.
        let mut covered_from = u64::MAX;
        let mut counted = 0;
        for frame in self.frames.iter().rev() {
            if frame.transparent || frame.link.effective_identifier.is_none() {
                continue;
            }
            ordinary -= 1;
            for signature in &frame.signatures {
                if signature.authenticated {
                    covered_from = covered_from.min(signature.coverage_first);
                }
            }
            let authenticated = frame.link.state != LinkState::Broken
                && (ordinary >= covered_from
                    || latest_signed_commit.is_some_and(|position| frame.position <= position));
            if authenticated {
                self.authenticated_positions.push(frame.position);
            }
            if !is_closing_index(frame.frame_type, known) {
                counted += 1;
                self.authenticated_frames += u64::from(authenticated);
            }
        }
        self.authenticated_positions.reverse();
        self.authenticity = match self.authenticated_frames {
            0 => Authenticity::Unauthenticated,
            n if n == counted => Authenticity::Authenticated,
            _ => Authenticity::PartlyAuthenticated,
        };
    }
}
