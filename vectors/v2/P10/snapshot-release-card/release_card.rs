// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0
//! Write both release descriptions, their modules, and a public snapshot to stdout.
use purrdf_core::canonical_labelling::{LabellingCapacity, Limit};
use purrdf_gts::v2::snapshot::native::NativePacking;
use purrdf_gts::v2::snapshot::{ProjectionVariant, SnapshotBinding, SnapshotOffer, SnapshotWriter};
use purrdf_gts::v2::{
    Binding, Item, Line, RdfFold, ReadCapacity, ReadGraph, ReferenceFold, Referent, ResolvedLeaf,
    SegmentWriter, Term, ValueName, read,
};
use std::io::{self, Write};

type TestResult<T> = Result<T, Box<dyn std::error::Error>>;
type Digest = [u8; 32];
const CARD: &str = "https://example.org/release-card";
const OPERATION: &str = "https://example.org/operations/status";
const MODULE: &str = "https://example.org/metadata/module";
const WASM: &str = "application/wasm";
struct Release<'a> {
    asset_iri: &'a str,
    version: &'a str,
    scope: &'a str,
    capability: &'a str,
    module: &'a [u8],
}

fn metadata(release: &Release<'_>) -> TestResult<(Vec<u8>, Digest)> {
    let mut fold = RdfFold::default();
    let operation = fold.intern_term(Term::Iri(OPERATION.into()))?;
    let graph = fold.intern_term(Term::Iri(CARD.into()))?;
    let mut asset = None;
    for (name, value) in [
        (MODULE, release.asset_iri),
        ("https://example.org/metadata/graphScope", release.scope),
        (
            "https://example.org/metadata/requestedCapability",
            release.capability,
        ),
        (
            "https://example.org/metadata/interface",
            "https://example.org/interfaces/status",
        ),
        ("https://example.org/metadata/version", release.version),
        (
            "https://example.org/metadata/inputSchema",
            "https://example.org/schemas/status-input",
        ),
        (
            "https://example.org/metadata/outputSchema",
            "https://example.org/schemas/status-output",
        ),
        (
            "https://example.org/metadata/skill",
            "https://example.org/skills/status",
        ),
    ] {
        let property = fold.intern_term(Term::Iri(name.into()))?;
        let value = fold.intern_term(Term::Iri(value.into()))?;
        fold.add_line(Line::Quad([operation, property, value], Some(graph)))?;
        if name == MODULE {
            asset = Some(value);
        }
    }
    let unit = ValueName::of(release.module);
    let mut records = ReferenceFold::default();
    records.bindings.push(Binding {
        term: ResolvedLeaf::Named(asset.ok_or("module property missing")?),
        referent: Referent::Blob(unit.digest),
    });
    let mut writer = SegmentWriter::new(Vec::new())?;
    writer.add_external_blob(unit, Some(WASM))?;
    writer.add_rdf_with_references(&fold, &records)?;
    let state = writer.add_commit()?;
    Ok((writer.into_inner(), state))
}

fn main() -> TestResult<()> {
    let released = [
        Release {
            asset_iri: "https://example.org/modules/one",
            version: "https://example.org/versions/one",
            scope: "https://example.org/graphs/archive",
            capability: "https://example.org/capabilities/read-metadata",
            module: b"\0asm\x01\0\0\0\0\x02\x01a",
        },
        Release {
            asset_iri: "https://example.org/modules/two",
            version: "https://example.org/versions/two",
            scope: "https://example.org/graphs/current",
            capability: "https://example.org/capabilities/read-content",
            module: b"\0asm\x01\0\0\0\0\x02\x01b",
        },
    ];
    let mut bytes = Vec::new();
    let mut sources = Vec::new();
    for release in &released {
        let (source, state) = metadata(release)?;
        bytes.extend_from_slice(&source);
        sources.push((source, state));
    }
    for release in &released {
        let mut writer = SegmentWriter::new(&mut bytes)?;
        writer.add_blob(release.module, Some(WASM))?;
        writer.add_commit()?;
    }
    let mut offers = Vec::new();
    let offset = bytes.len() as u64;
    let mut writer = SnapshotWriter::new(&mut bytes, offset, 4096)?;
    for (i, (source, state)) in sources.iter().enumerate() {
        let ReadGraph::Second(graph) = read(source, ReadCapacity::default())? else {
            return Err("source is not generation two".into());
        };
        let projection = graph.snapshot_projection(
            *state,
            ProjectionVariant::Visible,
            Limit::new(128),
            &mut LabellingCapacity::new(128, 16384),
        )?;
        let location = writer.write_native_layout(
            &projection,
            NativePacking {
                page_records: 8,
                fanout: 4,
                target_bytes: 4096,
                inline: true,
            },
            &[],
        )?;
        let mut items = source.as_slice();
        let mut count = 0;
        while let Some(item) = Item::first(items)? {
            count += 1;
            items = &items[item.bytes().len()..];
        }
        let commit_position = count - 1;
        offers.push(SnapshotOffer {
            binding: SnapshotBinding {
                state: *state,
                manifest: location,
                authority: None,
                variant: ProjectionVariant::Visible,
            },
            dataset: *projection.dataset_digest(),
            position: (i as u64, commit_position),
        });
    }
    writer.publish(&offers)?;
    io::stdout().lock().write_all(&bytes)?;
    Ok(())
}
