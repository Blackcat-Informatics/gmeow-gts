// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

//! The charges that the walk and the search-free pass share (L1 8.1 and 8.6).

use super::{input::Input, partition::Component};
use crate::v2::budget::rounds;

/// `ceil(n / 8)` for a logical size, the blocks of L1 8.1.
pub(crate) fn ceil8(size: u128) -> u128 {
    size.div_ceil(8)
}

/// The charge of one merge sort of items of the given logical sizes (L1 8.6, THE SORT BOUND):
/// `R(k) · Σ (1 + ceil(size / 8))`.
pub(crate) fn sort_charge(sizes: &[u128]) -> u128 {
    rounds(sizes.len()) * sizes.iter().map(|size| 1 + ceil8(*size)).sum::<u128>()
}

/// The START charges of lines (L1 8.1 (a)): `1 + ceil(b(l) / 8)` for each line, where `b(l)` is
/// the encoding length with every leaf free.
pub(crate) fn lines_units(input: &Input, lines: impl IntoIterator<Item = usize>) -> u128 {
    lines
        .into_iter()
        .map(|line| {
            let (length, _) = input.free_size(line);
            1 + ceil8(length)
        })
        .sum()
}

/// The charge of a sum of blocks (L1 8.6 item 14): `1 + ceil(size / 8)` for each logical size.
pub(crate) fn block_units(sizes: impl IntoIterator<Item = u128>) -> u128 {
    sizes.into_iter().map(|size| 1 + ceil8(size)).sum()
}

/// The units of the lines of a call (L1 8.1 (a), 8.6 item 11): the START charges of its lines.
pub(crate) fn line_units(input: &Input, component: &Component) -> u128 {
    lines_units(input, component.lines.iter().flatten().copied())
}
