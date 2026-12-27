// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

package v2

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
)

// HandoffLimits are the P12-2 ceilings of one verification pass.
type HandoffLimits struct {
	InputBytes, DecodedBytes, Pages, Fields, References, BytesHashed uint64
	CryptographicOperations, BytesWritten, RecoveryBytes             uint64
}

// DefaultHandoffLimits returns the ceilings that the checkpoint and handoff
// procedure names.
func DefaultHandoffLimits() HandoffLimits {
	return HandoffLimits{InputBytes: 1048576, DecodedBytes: 4194304, Pages: 64, Fields: 128, References: 256, BytesHashed: 16777216, CryptographicOperations: 1024, BytesWritten: 1048576, RecoveryBytes: 1048576}
}

func (l HandoffLimits) frozen() FrozenLimits {
	return FrozenLimits{InputBytes: l.InputBytes, DecodedBytes: l.DecodedBytes, BytesHashed: l.BytesHashed, Derivations: l.CryptographicOperations,
		Pages: l.Pages, Fields: l.Fields, References: l.References, Elements: DefaultFrozenLimits().Elements}
}

// HandoffSlot is the admitted extent, identifier and generation of one slot.
type HandoffSlot struct {
	Offset, Length uint64
	Identifier     Digest
	Generation     uint64
}

// HandoffFile holds the independently admitted facts about one working file.
// Nothing in the file supplies this authority. Assets names each release asset
// by the suffix of its IRI below Namespace. A verified file needs the assets
// "definition" and, for the candidate, "previous", "manifest" and "frozen".
type HandoffFile struct {
	Release                 Digest
	Length, PrefixLength    uint64
	SegmentKey              SegmentKey
	PageKey                 *StateKey
	Epoch, Generation       uint64
	Predecessor             StatePredecessor
	Assets                  map[string]FrozenPin
	Slots                   []HandoffSlot
	TerminalCommit          Digest
	SelectedImage, Manifest FrozenPin
	Namespace               string
}

// HandoffTrust names the publisher's P6 key and the key identifiers trusted for
// both releases.
type HandoffTrust struct {
	Key     HeldKey
	Trusted []Digest
}

// HandoffMap copies the value of an old field into a new one. A Publish name
// requires the value to be the asset of that name and stores its digest.
type HandoffMap struct {
	Source, Target uint64
	Publish        string
}

// HandoffView lists the P4 names, by digest, that the authorized caller cannot
// see, was not given or cannot fetch.
type HandoffView struct {
	Hidden, Omitted, Denied map[Digest]bool
}

// HandoffImage reads the elements of a recovered image.
type HandoffImage struct {
	image  []byte
	fields []frozenColumn
}

// Element returns the bytes of one byte-aligned element. It reports false for
// an unknown field, an index out of range, an absent optional element or an
// element that does not start and end on a byte.
func (h HandoffImage) Element(id, index uint64) ([]byte, bool) {
	at, ok := slices.BinarySearchFunc(h.fields, id, func(f frozenColumn, id uint64) int {
		switch {
		case f.id < id:
			return -1
		case f.id > id:
			return 1
		}
		return 0
	})
	if !ok || index >= h.fields[at].count {
		return nil, false
	}
	f := h.fields[at]
	start := f.first + f.stride*index
	if start%8 != 0 || f.width%8 != 0 {
		return nil, false
	}
	if f.optional {
		bit := f.presence + index
		if h.image[bit/8]&(1<<(bit%8)) == 0 {
			return nil, false
		}
	}
	return bytes.Clone(h.image[start/8 : (start+f.width)/8]), true
}

// HandoffHistory derives the request body that each intact decision of the
// source committed to, in the order of decisions. The application owns the
// request grammar and the invocation identifiers. Return an error for a
// decision whose generation or invocation it does not accept.
type HandoffHistory func(image HandoffImage, decisions []StateDecision) ([][]byte, error)

// HandoffRequest supplies everything the procedure leaves to the host. Head is
// the trusted head of the source. Only SuccessorHead can make the candidate
// current. Effects counts the dependent effects that wait on a switch to the
// candidate. A nil Mapping is an absent authorization. A nil History makes no
// application-level check of the source's decisions.
type HandoffRequest struct {
	Trust         HandoffTrust
	Head          *FrozenHead
	Mapping       []HandoffMap
	History       HandoffHistory
	Capacity      ReadCapacity
	Limits        HandoffLimits
	View          HandoffView
	SuccessorHead *FrozenHead
	Effects       uint64
}

// HandoffCapacity names the first refused resource and its requested total.
type HandoffCapacity struct {
	Resource  string
	Requested uint64
}

// Handoff reports each constituent outcome. A string stays empty when its
// check never ran. Export holds only when the whole handoff verified through
// the candidate's initialization: the source is admitted, frozen to its
// admitted pins and current, and the continuation, key rotation, mapping and
// both candidate banks hold. Frozen records the observation whether or not
// export holds.
type Handoff struct {
	SourceAdmitted, SuccessorAdmitted bool
	Source, Continuation, Mapping     string
	Completeness, KeyRotation         string
	Initialization                    string
	SuccessorFreshness                string
	// SelectedSource and SelectedCandidate are the little-endian bank masks of
	// the source's selection and of the candidate's first decision.
	SelectedSource, SelectedCandidate []byte
	Export                            bool
	Status                            string
	Capacity                          *HandoffCapacity
	KeyUses                           uint64
	DependentEffects                  uint64
	GuestInvocations                  uint64
	WorkingBytesWritten               uint64
	// Spent totals the pass. ReadBytes and ProtectionOperations count the
	// reads and protected opens of the locked files.
	Spent                           FrozenLimits
	ReadBytes, ProtectionOperations uint64
	FrozenImage, FrozenManifest     []byte
	SourceAssets                    map[FrozenPin][]byte
}

// countedKey counts every reservation that precedes a use of a secret.
type countedKey struct {
	inner StateCounters
	uses  *uint64
}

// ReserveOpen forwards to the wrapped counter and counts the reservation only when it is granted.
func (c countedKey) ReserveOpen() (func(), bool) {
	release, ok := c.inner.ReserveOpen()
	if ok {
		*c.uses++
	}
	return release, ok
}

// ReserveWrites forwards the reservation to the wrapped counter and counts the writes only when it is granted.
func (c countedKey) ReserveWrites(count uint64) bool {
	ok := c.inner.ReserveWrites(count)
	if ok {
		*c.uses += count
	}
	return ok
}

// releaseTables are the per-file release facts that the shared view holds.
type releaseTables struct {
	assets      map[FrozenPin]frozenAsset
	bindings    map[string]Digest
	names       map[Digest]bool
	releasePins map[Digest]FrozenPin
	missing     map[FrozenPin]string
	complete    string
}

func (v *frozenView) tables() releaseTables {
	return releaseTables{v.assets, v.bindings, v.names, v.releasePins, v.missing, v.complete}
}

func (v *frozenView) use(t releaseTables) {
	v.assets, v.bindings, v.names, v.releasePins, v.missing, v.complete = t.assets, t.bindings, t.names, t.releasePins, t.missing, t.complete
}

func emptyTables() releaseTables {
	return releaseTables{map[FrozenPin]frozenAsset{}, map[string]Digest{}, map[Digest]bool{}, map[Digest]FrozenPin{}, map[FrozenPin]string{}, "verified"}
}

type handoffFile struct {
	adm    HandoffFile
	store  StateStorage
	op     *stateOperation
	tables releaseTables
	assets map[FrozenPin][]byte
}

type handoffPass struct {
	req              HandoffRequest
	view             *frozenView
	uses             uint64
	read, protection uint64
	result           *Handoff
	// isolated runs stages under their own meters.
	isolated       bool
	sourceState    StateSelection
	sourceManifest []byte
	sourceFrozen   FrozenPin
}

func (a HandoffFile) check(role string, names ...string) error {
	if a.PageKey == nil || a.Namespace == "" {
		return fmt.Errorf("handoff %s admission lacks its page key or namespace", role)
	}
	for _, name := range names {
		if _, ok := a.Assets[name]; !ok {
			return fmt.Errorf("handoff %s admission lacks the asset %q", role, name)
		}
	}
	return nil
}

func (p *handoffPass) newFile(store StateStorage, adm HandoffFile) *handoffFile {
	key := *adm.PageKey
	if key.Counters != nil {
		key.Counters = countedKey{key.Counters, &p.uses}
	}
	l := p.req.Limits
	predecessor := adm.Predecessor
	op := &stateOperation{view: p.view, key: nil, admission: StateAdmission{
		Release: adm.Release, Definition: adm.Assets["definition"], PrefixLength: adm.PrefixLength, Key: &key, Predecessor: &predecessor,
		Capacity: p.req.Capacity, Limits: l.frozen(), RecoveryBytes: l.RecoveryBytes, WrittenBytes: l.BytesWritten, ProtectionOperations: l.CryptographicOperations,
	}}
	return &handoffFile{adm: adm, store: store, op: op, tables: emptyTables()}
}

// with runs one stage of a file under the shared meters of the pass.
func (p *handoffPass) with(f *handoffFile, stage func(op *stateOperation) error) error {
	if p.isolated {
		return p.separately(f, stage)
	}
	op := f.op
	p.view.use(f.tables)
	op.view = p.view
	op.report.ReadBytes, op.report.ProtectionOperations = p.read, p.protection
	err := stage(op)
	p.read, p.protection = op.report.ReadBytes, op.report.ProtectionOperations
	f.tables = p.view.tables()
	return err
}

// separately runs a stage of a file under its own meters, as the slot
// inventory and the freshness freeze are metered apart from the pass.
func (p *handoffPass) separately(f *handoffFile, stage func(op *stateOperation) error) error {
	op := f.op
	scratch := newFrozenView(FrozenRequest{Limits: p.req.Limits.frozen()})
	scratch.use(f.tables)
	shared := op.view
	read, protection := op.report.ReadBytes, op.report.ProtectionOperations
	op.view = scratch
	op.report.ReadBytes, op.report.ProtectionOperations = 0, 0
	err := stage(op)
	op.view = shared
	op.report.ReadBytes, op.report.ProtectionOperations = read, protection
	return err
}

func lockedSnapshot(store StateStorage, length uint64) ([]byte, error) {
	file, err := store.LockState(false)
	if err != nil {
		return nil, fmt.Errorf("lock the working file: %w", err)
	}
	defer func() { _ = file.Close() }() // a read lock writes nothing, so its close error changes no result
	size, err := file.Size()
	if err != nil {
		return nil, fmt.Errorf("size the working file: %w", err)
	}
	if size < 0 || uint64(size) != length || length > uint64(^uint(0)>>1) {
		return nil, fmt.Errorf("the working file has %d bytes, not the admitted %d", size, length)
	}
	raw := make([]byte, length)
	if n, err := file.ReadAt(raw, 0); n != len(raw) {
		return nil, fmt.Errorf("read the working file: %w", errors.Join(err, errors.New("short read")))
	}
	return raw, nil
}

// admit reads the immutable prefix, requires a valid, authenticated commit of a
// trusted signer and a complete sealed view, and resolves every admitted asset
// by its IRI. It returns the verdict of the assets: verified, opaque,
// unavailable or incomplete.
func (p *handoffPass) admit(ctx context.Context, f *handoffFile, view HandoffView) (string, error) {
	adm, v := f.adm, p.view
	v.use(emptyTables())
	defer func() { f.tables = v.tables() }()
	prefix := f.op.snapshot[:adm.PrefixLength]
	lim := p.req.Limits.frozen()
	if !v.debit("input_bytes", &v.report.Spent.InputBytes, lim.InputBytes, uint64(len(prefix))) {
		return "", v.stop
	}
	capacity := p.req.Capacity
	capacity.RegistryVersion = 3
	inputs := ReadInputs{HeldKeys: []HeldKey{p.req.Trust.Key}, TrustedKeys: p.req.Trust.Trusted, Sealing: SealingInput{SegmentKeys: []SegmentKey{adm.SegmentKey}}}
	work := newWork(ctx, capacity)
	result, b, err := readWhole(ctx, prefix, capacity, inputs, &work, availableEncoder())
	if err != nil {
		return "", err
	}
	file := result.File
	if err := frozenReadStop(file.Findings); err != nil {
		return "", err
	}
	if file.Tag != FileTagSecondGeneration || len(file.Segments) != 1 || len(b.wire.Segments) != 1 || b.content == nil {
		return "", stateFailure("invalid", nil)
	}
	seg, items := file.Segments[0], b.wire.Segments[0].Items
	if err := frozenReadStop(seg.Findings); err != nil {
		return "", err
	}
	last, ok := b.content.lastCommits[0]
	if !ok || last < 0 || last >= len(items) || len(file.Findings) != 0 || len(seg.Findings) != 0 ||
		seg.Offset != 0 || seg.Length != uint64(len(prefix)) || seg.Integrity != IntegrityIntact || seg.Authenticity != AuthenticityAuthenticated ||
		file.LeftOut != 0 || !file.Visible.Complete || file.End != EndAtAuthenticatedCommit && file.End != EndAtValidCommit {
		return "", stateFailure("invalid", nil)
	}
	for position := last + 1; position < len(items); position++ {
		if f := items[position].Frame; f == nil || f.Type != indexType && f.Type != 21 {
			return "", stateFailure("invalid", nil)
		}
	}
	if frame := items[last].Frame; frame == nil || frame.EffectiveID == nil || *frame.EffectiveID != adm.Release || frame.Payload.State != Verified {
		return "", stateFailure("invalid", nil)
	}
	signed := false
	for _, r := range seg.Frames {
		if err := frozenReadStop(r.Findings); err != nil {
			return "", err
		}
		if len(r.Findings) != 0 {
			return "", stateFailure("invalid", nil)
		}
		if int(r.Position) != last {
			continue
		}
		for _, s := range r.Signatures {
			if s.Status == SignatureStatusValid && s.Authenticated && slices.Contains(p.req.Trust.Trusted, s.KeyID) {
				signed = true
			}
		}
	}
	if !signed {
		return "", stateFailure("invalid", nil)
	}
	v.releaseBindings(b.content.segments[0], last, nil)
	if v.stop != nil {
		return "", v.stop
	}
	if v.complete != "verified" {
		return "", stateFailure("invalid", nil)
	}
	members := map[Digest]blobDeclaration{}
	if blobs := b.content.blobs[0]; blobs != nil {
		for _, d := range blobs.declarations {
			if d.location.segment == 0 && d.location.position < last && d.name.algorithm == 1 {
				members[d.name.digest] = d
			}
		}
	}
	f.assets = map[FrozenPin][]byte{}
	var blocked []string
	for _, suffix := range slices.Sorted(maps.Keys(adm.Assets)) {
		pin := adm.Assets[suffix]
		if !v.debit("references", &v.report.Spent.References, lim.References, 1) {
			return "", v.stop
		}
		bound, has := v.bindings[adm.Namespace+suffix]
		member, held := members[pin.Digest]
		switch {
		case view.Hidden[pin.Digest]:
			blocked = append(blocked, "opaque")
		case view.Denied[pin.Digest]:
			blocked = append(blocked, "unavailable")
		case view.Omitted[pin.Digest] || !has:
			blocked = append(blocked, "incomplete")
		case bound != pin.Digest || !held:
			return "", stateFailure("invalid", fmt.Errorf("asset %s", suffix))
		default:
			body, ok := member.bytes()
			if !ok {
				blocked = append(blocked, "incomplete")
				continue
			}
			got := v.pin(body)
			if v.stop != nil {
				return "", v.stop
			}
			if got != pin {
				return "", stateFailure("invalid", fmt.Errorf("asset %s", suffix))
			}
			f.assets[pin] = body
		}
	}
	for _, pin := range slices.SortedFunc(maps.Keys(f.assets), func(a, b FrozenPin) int { return bytes.Compare(a.encoding(), b.encoding()) }) {
		v.assets[pin] = frozenAsset{data: f.assets[pin], release: true}
		v.names[pin.Digest] = true
		v.releasePins[pin.Digest] = pin
	}
	for _, cause := range []string{"opaque", "unavailable", "incomplete"} {
		if slices.Contains(blocked, cause) {
			return cause, nil
		}
	}
	return "verified", nil
}

func handoffCapacity(err error) (*HandoffCapacity, bool) {
	var frozen *FrozenCapacity
	if errors.As(err, &frozen) {
		return &HandoffCapacity{frozen.Resource, frozen.Requested}, true
	}
	var stopped *ReadStopped
	if errors.As(err, &stopped) && stopped.Kind == StoppedBudget {
		return &HandoffCapacity{"read", 0}, true
	}
	var state *StateError
	if errors.As(err, &state) && state.Status == "capacity" {
		return &HandoffCapacity{"counters", 0}, true
	}
	return nil, false
}

// status turns a stage failure into the outcome that the dimension takes. A
// capacity stop, a cancelled read and a storage failure return as the error.
func status(err error) (string, error) {
	if _, ok := handoffCapacity(err); ok {
		return "", err
	}
	if errors.Is(err, errStateTorn) {
		return "invalid", nil
	}
	var state *StateError
	if errors.As(err, &state) && state.Status != "unavailable" {
		return state.Status, nil
	}
	return "", err
}

// inventory compares each slot's extent, identifier and generation with the
// admitted listing, outside the meter of the pass.
func (p *handoffPass) inventory(f *handoffFile) (bool, error) {
	ok := false
	err := p.separately(f, func(op *stateOperation) error {
		if err := op.walk(); err != nil {
			if _, capacity := handoffCapacity(err); capacity {
				return err
			}
			return nil
		}
		if op.revision != 2 {
			return nil
		}
		var slots []stateSlot
		for bank := range 2 {
			slots = append(slots, op.slots[bank]...)
		}
		if len(slots) != len(f.adm.Slots) {
			return nil
		}
		for i, slot := range slots {
			want := f.adm.Slots[i]
			if uint64(slot.start) != want.Offset || uint64(slot.id+33-slot.start) != want.Length {
				return nil
			}
			plain, err := op.openSlot(slot)
			if errors.Is(err, errStateTorn) {
				return nil
			}
			if err != nil {
				return err
			}
			opened := Digest(op.snapshot[slot.id : slot.id+32])
			if opened != want.Identifier || binary.LittleEndian.Uint64(plain) != want.Generation {
				clear(plain)
				return nil
			}
			clear(plain)
		}
		ok = stateTerminalID == f.adm.TerminalCommit
		return nil
	})
	return ok, err
}

// recover selects the greatest intact decision of a locked, durable snapshot.
// A freeze first runs the durability barrier.
func (p *handoffPass) recover(f *handoffFile, freeze bool) (StateSelection, error) {
	var sel StateSelection
	err := p.with(f, func(op *stateOperation) error {
		var err error
		sel, err = lockedRecover(op, f.store, freeze)
		return err
	})
	return sel, err
}

func lockedRecover(op *stateOperation, store StateStorage, freeze bool) (StateSelection, error) {
	file, err := store.LockState(false)
	if err != nil {
		return StateSelection{}, fmt.Errorf("lock the working file: %w", err)
	}
	defer func() { _ = file.Close() }() // a read lock writes nothing, so its close error changes no result
	op.file = file
	if freeze {
		if err := file.Sync(); err != nil {
			return StateSelection{}, stateFailure("indeterminate", err)
		}
	}
	if err := op.reload(); err != nil {
		return StateSelection{}, err
	}
	return op.recover()
}

func frozenManifest(release Digest, definition FrozenPin, instance Digest, epoch uint64, schema, placement FrozenPin, generation uint64, image FrozenPin) []byte {
	absent := encArray(encUint(1))
	return encArray(encText("gts2 frozen state"), encUint(1), encBytes(release[:]), definition.encoding(), encBytes(instance[:]), encUint(epoch),
		schema.encoding(), placement.encoding(), encUint(generation), image.encoding(), absent, absent)
}

// freeze returns the recovered selection, the exact logical image and the
// encoded P12-14 manifest of a durable observation.
func (p *handoffPass) freeze(f *handoffFile) (StateSelection, []byte, error) {
	sel, err := p.recover(f, true)
	if err != nil {
		return sel, nil, err
	}
	var manifest []byte
	err = p.with(f, func(op *stateOperation) error {
		image, err := op.name(sel.Image)
		if err != nil {
			return err
		}
		manifest = frozenManifest(op.admission.Release, op.admission.Definition, op.instance, op.epoch, op.schema, op.placement, sel.Generation, FrozenPin{image, uint64(len(sel.Image))})
		return nil
	})
	return sel, manifest, err
}

func (p *handoffPass) pinOf(f *handoffFile, data []byte) (FrozenPin, error) {
	var pin FrozenPin
	err := p.with(f, func(op *stateOperation) error {
		d, err := op.name(data)
		pin = FrozenPin{d, uint64(len(data))}
		return err
	})
	return pin, err
}

// mapImage applies the authorized mapping to the old image. Compare every byte
// of the result with the candidate's initial image afterwards.
func (p *handoffPass) mapImage(old, next *handoffFile, image []byte, mapping []HandoffMap) ([]byte, error) {
	column := func(op *stateOperation, id uint64) (frozenColumn, bool) {
		at, ok := slices.BinarySearchFunc(op.fields, id, func(f frozenColumn, id uint64) int {
			switch {
			case f.id < id:
				return -1
			case f.id > id:
				return 1
			}
			return 0
		})
		if !ok {
			return frozenColumn{}, false
		}
		return op.fields[at], true
	}
	output := make([]byte, len(next.op.initialData))
	for _, row := range mapping {
		before, bok := column(old.op, row.Source)
		after, aok := column(next.op, row.Target)
		if !bok || !aok {
			return nil, stateFailure("invalid", nil)
		}
		if before.count != 1 || after.count != 1 || after.optional {
			return nil, stateFailure("unsupported", nil)
		}
		if (before.kind != "bytes" && before.kind != "object") || before.first%8 != 0 || before.width%8 != 0 {
			return nil, stateFailure("invalid", nil)
		}
		if before.optional && image[before.presence/8]&(1<<(before.presence%8)) == 0 {
			return nil, stateFailure("invalid", nil)
		}
		value := bytes.Clone(image[before.first/8 : (before.first+before.width)/8])
		if row.Publish != "" {
			want, ok := next.adm.Assets[row.Publish]
			if !ok {
				return nil, stateFailure("invalid", nil)
			}
			got, err := p.pinOf(next, value)
			if err != nil {
				return nil, err
			}
			if got != want {
				return nil, stateFailure("invalid", nil)
			}
			value = want.Digest[:]
		}
		if uint64(len(value))*8 != after.width || after.first%8 != 0 {
			return nil, stateFailure("invalid", nil)
		}
		copy(output[after.first/8:], value)
	}
	return output, nil
}

// initialization verifies both banks and both decisions of the candidate under a
// durable lock. Selected-page recovery cannot prove it.
func (p *handoffPass) initialization(f *handoffFile) ([2][]byte, error) {
	var selections [2][]byte
	err := p.with(f, func(op *stateOperation) error {
		file, err := f.store.LockState(false)
		if err != nil {
			return fmt.Errorf("lock the working file: %w", err)
		}
		defer func() { _ = file.Close() }() // a read lock writes nothing, so its close error changes no result
		op.file = file
		if err := file.Sync(); err != nil {
			return stateFailure("indeterminate", err)
		}
		if err := op.reload(); err != nil {
			return err
		}
		n := len(op.ends)
		opened := [2][][]byte{}
		defer func() {
			for _, bank := range opened {
				for _, plain := range bank {
					clear(plain)
				}
			}
		}()
		for bank := range 2 {
			for _, slot := range op.slots[bank] {
				plain, err := op.openSlot(slot)
				if err != nil {
					if errors.Is(err, errStateTorn) {
						return stateFailure("invalid", err)
					}
					return err
				}
				opened[bank] = append(opened[bank], plain)
			}
		}
		var ids []byte
		start := uint64(0)
		for i, end := range op.ends {
			page := op.initialData[start/8 : end/8]
			start = end
			for bank := range 2 {
				if !bytes.Equal(opened[bank][i], append(make([]byte, 8), page...)) {
					return stateFailure("invalid", nil)
				}
			}
			slot := op.slots[0][i]
			ids = append(ids, op.snapshot[slot.id:slot.id+32]...)
		}
		bits := make([]byte, (n+7)/8)
		image, err := op.name(op.initialData)
		if err != nil {
			return err
		}
		directory, err := op.name(append(bytes.Clone(bits), ids...))
		if err != nil {
			return err
		}
		for bank := range 2 {
			body := opened[bank][n]
			zero := make([]byte, 64)
			if len(body) != 136+len(bits) || !bytes.Equal(body[:8], make([]byte, 8)) || !bytes.Equal(body[8:40], image[:]) || !bytes.Equal(body[40:104], zero) ||
				!bytes.Equal(body[104:136], directory[:]) || !bytes.Equal(body[136:], bits) {
				return stateFailure("invalid", nil)
			}
			selections[bank] = bytes.Clone(body[136:])
		}
		return nil
	})
	return selections, err
}

// VerifyHandoff applies the checks of P12 section 10 in order and stops at the
// first failure. The verifier owns release admission and asset resolution, the
// slot inventory, P12-7 selection, the durability barrier, repeat verification
// and freeze against the admitted pins, the head comparison, key rotation, the
// lineage and mapping checks, both candidate banks and the candidate's
// freshness. The caller supplies what the procedure leaves to the host.
//
// The result reports every dimension decided before the stop. A refused charge
// reports Status "capacity", the resource and its requested total. An
// unavailable page key reports Source or KeyRotation "opaque". A mapping that
// needs a repeated field or a presence bit reports Mapping "unsupported". The
// operation writes no working byte and invokes no guest. The returned error
// reports a failure of the storage, a cancelled read or an incomplete
// admission, none of which is an outcome of the procedure.
func VerifyHandoff(ctx context.Context, source, candidate StateStorage, old, next HandoffFile, req HandoffRequest) (Handoff, error) {
	if err := old.check("source", "definition"); err != nil {
		return Handoff{}, err
	}
	if err := next.check("candidate", "definition", "previous", "manifest", "frozen"); err != nil {
		return Handoff{}, err
	}
	if req.Limits == (HandoffLimits{}) {
		req.Limits = DefaultHandoffLimits()
	}
	result := Handoff{Status: "complete"}
	p := &handoffPass{req: req, result: &result}
	p.view = newFrozenView(FrozenRequest{Limits: req.Limits.frozen()})
	err := p.verify(ctx, source, candidate, old, next)
	if capacity, ok := handoffCapacity(err); ok {
		result.Status, result.Capacity, err = "capacity", capacity, nil
	}
	result.KeyUses = p.uses
	result.Spent = p.view.report.Spent
	result.ReadBytes, result.ProtectionOperations = p.read, p.protection
	return result, err
}

func (p *handoffPass) verify(ctx context.Context, source, candidate StateStorage, oldAdm, newAdm HandoffFile) error {
	r := p.result
	old, next := p.newFile(source, oldAdm), p.newFile(candidate, newAdm)
	// 1. Admit the source and the candidate.
	raw, err := lockedSnapshot(source, oldAdm.Length)
	if err != nil {
		return err
	}
	old.op.snapshot = raw
	verdict, err := p.admit(ctx, old, HandoffView{})
	if err == nil && verdict != "verified" {
		err = stateFailure("invalid", nil)
	}
	if err == nil {
		err = p.with(old, func(op *stateOperation) error { return op.definition() })
	}
	if err == nil && old.op.epoch != oldAdm.Epoch {
		err = stateFailure("invalid", nil)
	}
	if err != nil {
		outcome, passed := status(err)
		if passed != nil {
			return passed
		}
		r.Source = map[string]string{"opaque": "opaque"}[outcome]
		if r.Source == "" {
			r.Source = "invalid"
		}
		return nil
	}
	raw, err = lockedSnapshot(candidate, newAdm.Length)
	if err != nil {
		return err
	}
	next.op.snapshot = raw
	verdict, err = p.admit(ctx, next, p.req.View)
	if err != nil {
		if _, passed := status(err); passed != nil {
			return passed
		}
		r.Completeness = "invalid"
		return nil
	}
	r.Completeness = verdict
	r.SourceAssets = old.assets
	if verdict != "verified" {
		return nil
	}
	if r.SourceAdmitted, err = p.inventory(old); err != nil || !r.SourceAdmitted {
		return err
	}
	// 2. Freeze the source and compare it with the trusted head.
	if err := p.freezeSource(old); err != nil {
		outcome, passed := status(err)
		if passed != nil {
			return passed
		}
		r.Source = "invalid"
		if outcome == "indeterminate" {
			r.Source = "indeterminate"
		}
		return nil
	}
	state := p.sourceState
	r.FrozenImage, r.FrozenManifest = state.Image, p.sourceManifest
	r.Source = FrozenHead{Instance: old.op.instance, Epoch: old.op.epoch, Generation: state.Generation, Manifest: p.sourceFrozen}.compare(p.req.Head)
	if r.Source != "current" {
		return nil
	}
	return p.check(old, next)
}

// freezeSource selects the source's decision, freezes it under the durability
// barrier and compares the frozen image and manifest with the admitted pins.
func (p *handoffPass) freezeSource(f *handoffFile) error {
	state, err := p.recover(f, false)
	if err != nil {
		return err
	}
	defer clear(state.Image)
	if state.Generation != f.adm.Generation {
		return stateFailure("invalid", nil)
	}
	frozen, manifest, err := p.freeze(f)
	if err != nil {
		return err
	}
	if !bytes.Equal(frozen.Image, state.Image) {
		return stateFailure("invalid", nil)
	}
	if p.req.History != nil {
		if err := p.checkHistory(f, frozen); err != nil {
			return err
		}
	}
	pin, err := p.pinOf(f, manifest)
	if err != nil {
		return err
	}
	if pin != f.adm.Manifest {
		return stateFailure("invalid", nil)
	}
	image, err := p.pinOf(f, frozen.Image)
	if err != nil {
		return err
	}
	if image != f.adm.SelectedImage {
		return stateFailure("invalid", nil)
	}
	frozen.Selection = state.Selection
	p.sourceState, p.sourceManifest, p.sourceFrozen = frozen, manifest, pin
	return nil
}

// checkHistory requires each intact decision to commit to the request that the
// caller derives for it.
func (p *handoffPass) checkHistory(f *handoffFile, state StateSelection) error {
	bodies, err := p.req.History(HandoffImage{state.Image, f.op.fields}, slices.Clone(state.Decisions))
	if err != nil {
		return stateFailure("invalid", err)
	}
	if len(bodies) != len(state.Decisions) || len(bodies) == 0 {
		return stateFailure("invalid", nil)
	}
	for i, body := range bodies {
		pin, err := p.pinOf(f, body)
		if err != nil {
			return err
		}
		if pin.Digest != state.Decisions[i].Request {
			return stateFailure("invalid", nil)
		}
	}
	return nil
}

// check applies the lineage, mapping and initialization checks to the
// candidate, given a current source.
func (p *handoffPass) check(old, next *handoffFile) error {
	r := p.result
	oldKey, newKey := old.adm.PageKey, next.adm.PageKey
	if subtle.ConstantTimeCompare(oldKey.Secret[:], newKey.Secret[:]) == 1 || oldKey.ID == newKey.ID {
		r.KeyRotation = "invalid"
		return nil
	}
	r.KeyRotation = "verified"
	predecessor := StatePredecessor{old.adm.Assets["definition"], p.sourceFrozen}
	bound := func(pin FrozenPin) ([]byte, bool) {
		body, ok := next.assets[pin]
		return body, ok
	}
	// The lineage check decides the continuation before anything else of the
	// candidate is judged. A malformed definition decides neither.
	definition, found := bound(next.adm.Assets["definition"])
	if !found {
		r.Completeness = "invalid"
		return nil
	}
	err := p.with(next, func(op *stateOperation) error { return op.view.lineage(definition, predecessor, bound) })
	if err != nil {
		outcome, passed := status(err)
		if passed != nil {
			return passed
		}
		if outcome == "continuation" {
			r.Continuation = "invalid"
		} else {
			r.Completeness = "invalid"
		}
		return nil
	}
	r.Continuation = "verified"
	next.op.admission.Predecessor = &predecessor
	err = p.with(next, func(op *stateOperation) error { return op.definition() })
	if err != nil {
		outcome, passed := status(err)
		if passed != nil {
			return passed
		}
		switch outcome {
		case "migration":
			r.Mapping = "invalid"
		case "opaque":
			r.KeyRotation = "opaque"
		default:
			r.Completeness = "invalid"
		}
		return nil
	}
	// 3. Check the mapping in the separately admitted candidate.
	ok, err := p.mapped(old, next)
	if err != nil {
		outcome, passed := status(err)
		if passed != nil {
			return passed
		}
		if outcome == "unsupported" {
			r.Mapping = "unsupported"
			return nil
		}
		ok = false
	}
	r.Mapping = "invalid"
	if ok {
		r.Mapping = "verified"
	}
	if !ok {
		return nil
	}
	// 4. Check the candidate's two banks and both decisions.
	if r.SuccessorAdmitted, err = p.inventory(next); err != nil {
		return err
	}
	if !r.SuccessorAdmitted {
		r.Initialization = "invalid"
		return nil
	}
	selections, err := p.initialization(next)
	if err != nil {
		outcome, passed := status(err)
		if passed != nil {
			return passed
		}
		r.Initialization = "invalid"
		if outcome == "indeterminate" {
			r.Initialization = "indeterminate"
		}
		return nil
	}
	if slices.ContainsFunc(selections[0], func(b byte) bool { return b != 0 }) || slices.ContainsFunc(selections[1], func(b byte) bool { return b != 0 }) {
		r.Initialization = "invalid"
		return nil
	}
	r.Initialization = "verified"
	r.SelectedSource, r.SelectedCandidate = p.sourceState.Selection, selections[0]
	// 5. Report. A separate trusted head alone establishes the candidate's currency.
	p.isolated = true
	_, manifest, err := p.freeze(next)
	var fresh FrozenPin
	if err == nil {
		fresh, err = p.pinOf(next, manifest)
	}
	p.isolated = false
	if err != nil {
		outcome, passed := status(err)
		if passed != nil {
			return passed
		}
		r.Initialization = "invalid"
		if outcome == "indeterminate" {
			r.Initialization = "indeterminate"
		}
		return nil
	}
	if fresh != next.adm.Manifest {
		r.Initialization = "invalid"
		return nil
	}
	r.Export = true
	r.SuccessorFreshness = FrozenHead{Instance: next.op.instance, Epoch: next.op.epoch, Manifest: fresh}.compare(p.req.SuccessorHead)
	if r.SuccessorFreshness == "current" && r.SourceAdmitted && r.SuccessorAdmitted {
		r.DependentEffects = p.req.Effects
	}
	return nil
}

// mapped applies the authorized mapping to the frozen image and compares every
// resulting byte with the candidate's initial image and admitted pin.
func (p *handoffPass) mapped(old, next *handoffFile) (bool, error) {
	if p.req.Mapping == nil || next.adm.Assets["previous"] != old.adm.Assets["definition"] {
		return false, nil
	}
	image, manifest := p.sourceState.Image, p.sourceManifest
	if !bytes.Equal(next.assets[next.adm.Assets["manifest"]], manifest) || !bytes.Equal(next.assets[next.adm.Assets["frozen"]], image) {
		return false, nil
	}
	mapped, err := p.mapImage(old, next, image, p.req.Mapping)
	if err != nil {
		return false, err
	}
	err = p.with(next, func(op *stateOperation) error {
		if !op.view.validImage(mapped, op.fields, op.ends) {
			if op.view.stop != nil {
				return op.view.stop
			}
			return stateFailure("invalid", nil)
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if !bytes.Equal(mapped, next.op.initialData) {
		return false, nil
	}
	pin, err := p.pinOf(next, mapped)
	return pin == next.adm.SelectedImage, err
}

// AttemptStateWrite tries one exclusive write and reports its disposition,
// "written" or "denied", and the number of bytes it changed. A write that the
// storage refuses as a permission failure, or any write to a certified file,
// is denied. Any other failure returns as the error.
func AttemptStateWrite(storage StateStorage, size uint64, offset int64, data []byte) (outcome string, changed uint64, err error) {
	file, err := storage.LockState(true)
	if err != nil {
		return "", 0, fmt.Errorf("lock the working file: %w", err)
	}
	defer func() {
		if cerr := file.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("release the working file: %w", cerr))
		}
	}()
	read := func() ([]byte, error) {
		raw := make([]byte, size)
		if n, err := file.ReadAt(raw, 0); n != len(raw) {
			return nil, errors.Join(err, errors.New("short read"))
		}
		return raw, nil
	}
	before, err := read()
	if err != nil {
		return "", 0, err
	}
	outcome = "written"
	if file.Certified() {
		outcome = "denied"
	} else if n, err := file.WriteAt(data, offset); errors.Is(err, fs.ErrPermission) {
		outcome = "denied"
	} else if err != nil || n != len(data) {
		return "", 0, errors.Join(err, errors.New("write the working file"))
	}
	after, err := read()
	if err != nil {
		return "", 0, err
	}
	changed = 0
	for i := range before {
		if before[i] != after[i] {
			changed++
		}
	}
	return outcome, changed, nil
}

// CheckHandoffClone judges a writable clone of a frozen image. A clone is valid
// when it starts a new instance at epoch zero without a migration, takes the
// admitted frozen image as its initial data and holds fresh key material. The
// lineage check of P12-22 against the source's admitted definition and frozen
// manifest decides whether it continues the source; a clone at epoch zero never
// does. The image validation charges the limits as the main path does. A refused
// charge returns its capacity as the error.
func CheckHandoffClone(definition []byte, sourceInstance Digest, predecessor StatePredecessor, sourceKey, key *StateKey, frozen []byte, assets map[FrozenPin][]byte, limits HandoffLimits) (valid, continues bool, err error) {
	v := newFrozenView(FrozenRequest{Limits: limits.frozen()})
	tables := emptyTables()
	for pin, data := range assets {
		tables.assets[pin] = frozenAsset{data: data, release: true}
		tables.names[pin.Digest] = true
		tables.releasePins[pin.Digest] = pin
	}
	v.use(tables)
	bound := func(pin FrozenPin) ([]byte, bool) {
		data, ok := assets[pin]
		return data, ok
	}
	c := v.cursor(definition)
	c.record(10)
	c.check(c.text() == "gts2 state" && c.uint() == 1, WrongType)
	instance, epoch := c.digest(), c.uint()
	schema, placement, initial := c.pin(), c.pin(), c.pin()
	var ends []uint64
	var extent uint64
	for range c.bounded(4096) {
		size := c.positive()
		if !v.count("page_bytes", size, 65536) {
			return false, false, v.stop
		}
		extent += size
		ends = append(ends, extent*8)
	}
	c.record(2)
	protection := c.label(255)
	var keyID Digest
	hasKey := c.option(func() { keyID = c.digest() })
	migration := c.option(c.skipRecord)
	if v.stop != nil {
		return false, false, v.stop
	}
	sound := c.end() == "" && epoch == 0 && !migration && instance != sourceInstance && len(ends) > 0 && protection == "private" && hasKey &&
		keyID == key.ID && keyID != sourceKey.ID && subtle.ConstantTimeCompare(key.Secret[:], sourceKey.Secret[:]) == 0
	if sound {
		pin := v.pin(frozen)
		if v.stop != nil {
			return false, false, v.stop
		}
		sound = initial == pin && extent == uint64(len(frozen))
	}
	if sound {
		schemaBody, sok := bound(schema)
		layoutBody, lok := bound(placement)
		var fields []frozenColumn
		status := "invalid"
		if sok && lok {
			fields, status = v.decodeFields(schemaBody, layoutBody)
		}
		sound = status == "verified" && v.validImage(frozen, fields, ends)
		if v.stop != nil {
			return false, false, v.stop
		}
	}
	if !sound {
		return false, false, nil
	}
	if err := v.lineage(definition, predecessor, bound); err != nil {
		var state *StateError
		if errors.As(err, &state) && state.Status == "continuation" {
			return true, false, nil
		}
		return false, false, err
	}
	return true, true, nil
}
