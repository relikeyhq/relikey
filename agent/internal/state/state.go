// SPDX-License-Identifier: EUPL-1.2

// Package state keeps what an edge must not lose: the floors (bundle serial, newest
// signed time, ceiling serial), the last verified bundle and the applied serial.
//
// Two slots (A/B), each a generation number, a sha256 and the record. A write goes to
// the slot not holding the newest generation: a temporary file, fsync, rename, fsync of
// the directory. A torn or reverted write leaves the other slot readable. Floors only
// rise. A record equal to the stored one is not written again: edge hardware often boots
// from flash (AG-14). Unreadable state fails closed: losing the floors is a reinstall
// (docs/go-engineering.md, State on disk; GE-14, GE-15).
//
// The head of the event chain (decision 0025 point 2) is kept the same way in a pair of
// small slots of its own, written once per event, so an event never rewrites the bundle.
// Its sequence only rises; unreadable, it fails closed too, since starting the sequence
// again would reuse numbers.
package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"regexp"
	"runtime"
	"sync"

	"relikey/agent/internal/kcedge"
	"relikey/agent/pkg/events"
)

// Record is the state of one edge.
type Record struct {
	Floors        kcedge.State `json:"floors"`
	AppliedSerial int64        `json:"applied_serial"`
	// AppliedHead is the records_head of the bundle applied in full (edge protocol 1.4), echoed in each report; absent
	// when that bundle carried none.
	AppliedHead jsontext.Value `json:"applied_records_head,omitempty"`
	Bundle      *kcedge.Sealed `json:"bundle,omitempty"`
	// Held are the leases whose role the bastion was seen holding, by lease id: when such a lease is no longer live
	// and the role is seen gone, the removal is confirmed (edge protocol 1.4, the leaver proof).
	Held map[string]Assignment `json:"held_leases,omitempty"`
	// Removals are the confirmed removals not yet delivered in a report, oldest first.
	Removals []kcedge.Removal `json:"removals,omitempty"`
	// EndedEarly are lease_ended_early incidents not yet delivered, oldest first.
	EndedEarly []kcedge.EndedEarly `json:"ended_early,omitempty"`
	// Where the newest bundle was verified, to bound elapsed time without trusting the
	// wall clock: the boot it happened in and the boot clock then (decision 0007 point 4).
	BootID       string `json:"boot_id,omitempty"`
	BootAtVerify int64  `json:"boot_at_verify_ns,omitempty"`
	WallAtVerify string `json:"wall_at_verify,omitempty"`
	// The start anchor (edge protocol 1.5): verified time only, the newest verified bundle's issue time or the desk's
	// time answer, with the boot reading at its arrival (in BootID's boot); starts are judged on it, never on the clock.
	StartAt   string `json:"start_at,omitempty"`
	StartBoot int64  `json:"start_boot_ns,omitempty"`
	// Ended is set when the desk sent a valid ended notice: nothing is live again.
	Ended bool `json:"ended,omitempty"`
	// Owned are the bastion accounts the agent manages, by the bastion's id: an account stays the agent's when its
	// description is changed behind the agent's back (security review 2026-12). Updated when the set changes.
	Owned map[string]bool `json:"owned_accounts,omitempty"`
}

// Assignment is what a lease got on the bastion: a role on an account.
type Assignment struct {
	User string `json:"user"`
	Role string `json:"role"`
}

type slot struct {
	Gen    int64          `json:"gen"`
	SHA256 string         `json:"sha256"`
	Body   jsontext.Value `json:"body"`
	// Schema is the layout of Body; absent means 1. An agent refuses a slot of a newer schema than its own rather than
	// read it without the fields it does not know and save it again without them (security review 2026-12, RT-6).
	Schema int `json:"schema,omitempty"`
}

// Schema is the layout of the state this agent reads and writes. A release that changes it declares rollback none in
// its manifest (decision 0029 point 7): the release before it could not read the state it leaves.
const Schema = 1

var (
	slots      = [2]string{"state-a.json", "state-b.json"}
	chainSlots = [2]string{"chain-a.json", "chain-b.json"}
)

// maxChainSlot is far above a chain head's size.
const maxChainSlot = 4 << 10

// maxSlot holds the largest bundle the KeyClerk client accepts (16 MiB) as base64 with room
// to spare; Save refuses a record larger than this, so nothing written is unloadable.
const maxSlot = 48 << 20

// Store is the state directory. One Store per directory and process.
type Store struct {
	mu   sync.Mutex
	root *os.Root
	gen  int64
	cur  int // index of the slot holding gen; -1 when empty
	rec  Record
	body []byte // rec as stored in slot cur, to tell an unchanged record (AG-14)
	// The event chain's head, in its own slots.
	chainGen int64
	chainCur int
	chain    events.Head
	// unlock releases the exclusive lock: two agents on one directory would interleave
	// generations and could lower the floors (AG-12).
	unlock func()
}

// Open opens the state directory. Unless lab is set it refuses a directory others can
// read and, on Linux, one on tmpfs or overlay (the floors would not survive).
func Open(dir string, lab bool) (*Store, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("state directory %s: %w (create it 0700, owned by the agent's user)", dir, err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("state directory %s is not a directory", dir)
	}
	if !lab {
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("state directory %s is %v: make it 0700 so only the agent's user can read it", dir, fi.Mode().Perm())
		}
		if err := checkDurable(dir); err != nil {
			return nil, err
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	unlock, err := lockDir(root)
	if err != nil {
		root.Close()
		return nil, fmt.Errorf("state directory %s: %w", dir, err)
	}
	s := &Store{root: root, cur: -1, chainCur: -1, unlock: unlock}
	if err := s.load(); err != nil {
		unlock()
		root.Close()
		return nil, err
	}
	return s, nil
}

// Peek reads the newest valid record without taking the directory's lock, for a command that runs beside the agent
// (promote reads the newest signed time). It never writes; each slot is written whole and renamed into place, so a
// read sees an old slot or a new one, never half of one. A fresh install reads as the zero record.
func Peek(dir string) (Record, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Record{}, fmt.Errorf("state directory %s: %w", dir, err)
	}
	defer root.Close()
	s := &Store{root: root, cur: -1}
	present, valid, newer := loadPair(s, slots, maxSlot, &s.gen, &s.cur, &s.rec, nil)
	if newer != 0 {
		return Record{}, fmt.Errorf("the edge state was written by a newer agent (state schema %d, this one reads %d)", newer, Schema)
	}
	if present && !valid {
		return Record{}, errors.New("the edge state is unreadable in both slots")
	}
	return s.rec, nil
}

// Close releases the lock and the directory.
func (s *Store) Close() error {
	s.unlock()
	return s.root.Close()
}

// Get returns the newest record (zero for a fresh install).
func (s *Store) Get() Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec
}

func (s *Store) load() error {
	present, valid, newer := loadPair(s, slots, maxSlot, &s.gen, &s.cur, &s.rec, &s.body)
	if newer == 0 {
		var chainPresent, chainValid bool
		chainPresent, chainValid, newer = loadPair(s, chainSlots, maxChainSlot, &s.chainGen, &s.chainCur, &s.chain, nil)
		if newer == 0 && chainPresent && !chainValid {
			return errors.New("the event chain head is unreadable in both slots: refusing to start, since the event " +
				"sequence would start again and reuse numbers (restore the state directory from a backup; or remove " +
				"chain-a.json and chain-b.json to start a new chain, which a verifier then sees as a break)")
		}
	}
	if newer != 0 {
		return fmt.Errorf("the edge state was written by a newer agent (state schema %d, this agent reads %d): "+
			"refusing to start, since reading it would drop what this agent does not know; run the newer release "+
			"again (relikey-update resume), or restore the state directory from the backup made before it", newer, Schema)
	}
	if present && !valid {
		return errors.New("the edge state is unreadable in both slots: refusing to start without floors " +
			"(restore the state directory from a backup, or re-enrol the edge)")
	}
	return nil
}

// loadPair reads the newest valid slot of a pair into v, with its generation and index, and its body as stored into
// raw when raw is not nil; it says whether either slot exists, whether either is valid, and the schema of a slot newer
// than this agent's (0 when none: such a slot is never read).
func loadPair[T any](s *Store, pair [2]string, limit int64, gen *int64, cur *int, v *T, raw *[]byte) (present, valid bool, newer int) {
	for i, name := range pair {
		b, err := s.read(name, limit)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		present = true
		if err != nil {
			continue
		}
		var sl slot
		if json.Unmarshal(b, &sl) != nil {
			continue
		}
		sum := sha256.Sum256(sl.Body)
		if hex.EncodeToString(sum[:]) != sl.SHA256 {
			continue
		}
		if sl.Schema > Schema {
			newer = max(newer, sl.Schema)
			continue
		}
		var r T
		if json.Unmarshal(sl.Body, &r) != nil {
			continue
		}
		valid = true
		if *cur == -1 || sl.Gen > *gen {
			*gen, *cur, *v = sl.Gen, i, r
			if raw != nil {
				*raw = sl.Body
			}
		}
	}
	return present, valid, newer
}

func (s *Store) read(name string, limit int64) ([]byte, error) {
	f, err := s.root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("state slot too large")
	}
	return b, err
}

// ErrFloorDown is returned when a write would lower a floor.
var ErrFloorDown = errors.New("a floor would go down")

// Save writes r as the next generation, unless r equals the stored record. It refuses to
// lower any floor. The agent's accounts (Owned) are the store's own: Save keeps the stored set whatever r holds, so a
// part of a tick that saves a record it read earlier never drops an account recorded since; SetOwned and AddOwned
// change them.
func (s *Store) Save(r Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.Owned = s.rec.Owned
	return s.save(r)
}

// SetOwned replaces the agent's accounts (the ids a read of the bastion found to be the agent's).
func (s *Store) SetOwned(ids map[string]bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.rec
	r.Owned = maps.Clone(ids)
	if len(r.Owned) == 0 {
		r.Owned = nil
	}
	return s.save(r)
}

// AddOwned records accounts the agent has just created, before anything else can change them on the bastion.
func (s *Store) AddOwned(ids ...string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.rec
	r.Owned = maps.Clone(r.Owned)
	if r.Owned == nil {
		r.Owned = map[string]bool{}
	}
	for _, id := range ids {
		r.Owned[id] = true
	}
	return s.save(r)
}

func (s *Store) save(r Record) error {
	old := s.rec.Floors
	if r.Floors.Serial < old.Serial || r.Floors.CeilingSerial < old.CeilingSerial ||
		(old.Newest != "" && r.Floors.Newest < old.Newest) { // fixed-width UTC times sort as strings
		return fmt.Errorf("%w: serial %d->%d, ceiling %d->%d, newest %q->%q", ErrFloorDown,
			old.Serial, r.Floors.Serial, old.CeilingSerial, r.Floors.CeilingSerial, old.Newest, r.Floors.Newest)
	}
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if s.cur != -1 && bytes.Equal(body, s.body) {
		return nil // unchanged: a rewrite would only wear the flash (AG-14)
	}
	sum := sha256.Sum256(body)
	out, err := json.Marshal(slot{Gen: s.gen + 1, SHA256: hex.EncodeToString(sum[:]), Body: body, Schema: Schema})
	if err != nil {
		return err
	}
	if len(out) > maxSlot {
		return fmt.Errorf("the edge state would be %d bytes, over the %d a restart can read: not written", len(out), maxSlot)
	}
	next := 0
	if s.cur == 0 {
		next = 1
	}
	if err := s.write(slots[next], out); err != nil {
		// After a failed fsync Linux may drop the dirty pages: never trust the write,
		// re-read from disk on the next start.
		return fmt.Errorf("writing the edge state: %w", err)
	}
	s.gen, s.cur, s.rec, s.body = s.gen+1, next, r, body
	return nil
}

func (s *Store) write(name string, b []byte) error {
	tmp := name + ".tmp"
	f, err := s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, bytes.NewReader(b)); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := s.root.Rename(tmp, name); err != nil {
		return err
	}
	if runtime.GOOS == "windows" { // directories cannot be fsynced there (development only)
		return nil
	}
	d, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Chain returns the stored head of the event chain (zero before the first event).
func (s *Store) Chain() events.Head {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.chain
}

// ErrChainDown is returned when a head would not move the sequence up: a number would be used twice.
var ErrChainDown = errors.New("the event sequence would not rise")

// SaveChain stores h as the event chain's head, in the slot not holding the newest generation. The sequence must
// rise and the epoch must not fall.
func (s *Store) SaveChain(h events.Head) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h.Seq <= s.chain.Seq || h.Epoch < s.chain.Epoch {
		return fmt.Errorf("%w: sequence %d->%d, epoch %d->%d", ErrChainDown, s.chain.Seq, h.Seq, s.chain.Epoch, h.Epoch)
	}
	body, err := json.Marshal(h)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	out, err := json.Marshal(slot{Gen: s.chainGen + 1, SHA256: hex.EncodeToString(sum[:]), Body: body, Schema: Schema})
	if err != nil {
		return err
	}
	next := 0
	if s.chainCur == 0 {
		next = 1
	}
	if err := s.write(chainSlots[next], out); err != nil {
		return fmt.Errorf("writing the event chain head: %w", err)
	}
	s.chainGen, s.chainCur, s.chain = s.chainGen+1, next, h
	return nil
}

var moduleName = regexp.MustCompile(`^[0-9a-f]{64}$`)

// WriteModule keeps a verified policy module by its sha256 (KeyClerk 0.23.0 names
// modules by hash; the agent fetches each once per policy change, not every pull).
func (s *Store) WriteModule(sha256hex string, b []byte) error {
	if !moduleName.MatchString(sha256hex) {
		return fmt.Errorf("%q is not a module hash", sha256hex)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.write("module-"+sha256hex+".wasm", b)
}

// HasModule says whether a module with this hash is kept.
func (s *Store) HasModule(sha256hex string) bool {
	if !moduleName.MatchString(sha256hex) {
		return false
	}
	_, err := s.root.Stat("module-" + sha256hex + ".wasm")
	return err == nil
}

// WriteStatus replaces status.json or status.html in the state directory (atomically,
// outside the slots).
func (s *Store) WriteStatus(name string, b []byte) error {
	if name != "status.json" && name != "status.html" && name != "metrics.prom" {
		return fmt.Errorf("%s is not a status file", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.write(name, b)
}
