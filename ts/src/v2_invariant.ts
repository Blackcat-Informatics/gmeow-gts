// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

/**
 * A broken invariant of the v2 engine: a state that the code has already ruled out. It is raised
 * only where the engine's own classification makes the state impossible.
 */
export class V2InvariantError extends Error {}
