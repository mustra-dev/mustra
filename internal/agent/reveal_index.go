package agent

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The Reveal index: what earlier scans learned about each file, so that a
// rescan reads only the files that changed. Nearly all the time of a scan is
// spent matching expressions, so the index keeps what each rule found in a
// file and not only the file's hash.
//
// A file counts as unchanged when its size, modification time, change time and
// inode are the same (on Windows also its journal number); see
// reveal_index_unix.go and reveal_index_windows.go for why its owner cannot
// put all of them back. Anything that is not certain is read again.
//
// The index holds no file text and no file names: a file is known by a salted
// hash of its path. For a file with findings it holds what the report holds,
// the counts and the masked snippet.
//
// It is one file, read whole when a scan starts and replaced whole when one
// ends. It is separate from the agent's database, where a large write would
// hold up the outbox, and it ends with its own checksum: a damaged one is
// discarded, and the scan reads every file as if there had been none.

const (
	revealIndexDir  = "reveal-index"
	revealIndexName = "index"

	// The limits of the index. 200,000 files is what one scan may look at;
	// they take 16 MB on disk, 24 MB with the most findings, and about twice
	// that in memory while a scan runs.
	revealIndexMaxFiles    = 200_000
	revealIndexMaxRules    = 64      // one bit each in revealRecord.rules
	revealIndexMaxFindings = 8 << 20 // bytes, all rules together
	revealIndexMaxSnippet  = 4 << 10 // a longer one is not kept, and its file is read again
	revealIndexMaxBytes    = 64 << 20

	// revealIndexKeepDays is how long an entry, a rule or the whole index
	// lasts without being used.
	revealIndexKeepDays = 45

	revealIndexMagic = "mustra-reveal-index\x01"
)

// The versions of what the index remembers. Raise one when the same file could
// come to another result: a reader's for the text it takes from a file,
// revealSearchVersion for what is found in a text. Results that depend on it
// are then worked out again. TestRevealIndexVersions notices a change to the
// code behind them.
const (
	revealTextVersion   = 1
	revealOfficeVersion = 1
	revealPDFVersion    = 1
	revealSearchVersion = 1
)

// Which reader a file's name selects.
const (
	revealKindText uint8 = iota
	revealKindOffice
	revealKindPDF
	revealKinds
)

var revealKindVersions = [revealKinds]uint16{revealTextVersion, revealOfficeVersion, revealPDFVersion}

func revealKind(ext string) uint8 {
	switch ext {
	case "docx", "xlsx", "pptx", "odt", "ods":
		return revealKindOffice
	case "pdf":
		return revealKindPDF
	}
	return revealKindText
}

// revealSettle is how long a file must have been left alone before it is
// remembered. Times are only as fine as the file system keeps them, and Linux
// may note a write through a memory map half a minute late, so a file that
// changed just now could change again without looking different.
var revealSettle = time.Minute

// revealState identifies one state of a file; see revealFileState.
type revealState [16]byte

type revealRecord struct {
	key     [16]byte
	state   revealState
	sum     [32]byte
	rules   uint64 // the rules whose outcome for this state is known
	seen    uint32 // day a scan last met the file
	kind    uint8
	flags   uint8
	dropped bool // in memory only: not written, and free to reuse
}

// revealBinary: a file with a text name whose content is not text.
const revealBinary uint8 = 1

type revealRuleSlot struct {
	rule  [16]byte // whose rule; an edited rule takes its old place
	print [16]byte // everything about it that decides an outcome
	used  uint32   // day; 0 is a free slot
}

type revealFound struct {
	pattern   uint16 // position in the rule, which the rule's print covers
	count     uint32
	confirmed uint32
	snippet   string
}

// revealOutcome is what one rule came to in one file.
type revealOutcome struct {
	ok         bool // it was searched
	unreadable bool // it is a document that could not be read, or not all of it
	found      []revealFound
}

func (o revealOutcome) clean() bool { return o.ok && !o.unreadable && len(o.found) == 0 }

func (o revealOutcome) size() int {
	n := 16
	for _, f := range o.found {
		n += 16 + len(f.snippet)
	}
	return n
}

type revealAt struct {
	file int32
	slot uint8
}

type revealIndexData struct {
	salt    [16]byte
	slots   [revealIndexMaxRules]revealRuleSlot
	files   []revealRecord
	byKey   map[[16]byte]int32
	unclean map[revealAt]revealOutcome // the outcomes that are not clean()
	size    int                        // of unclean
	spare   []int32                    // places in files that can be reused
	looked  bool                       // spare was filled
	dirty   bool
}

func newRevealIndexData() *revealIndexData {
	d := &revealIndexData{byKey: map[[16]byte]int32{}, unclean: map[revealAt]revealOutcome{}, dirty: true}
	_, _ = rand.Read(d.salt[:])
	return d
}

func revealDay(t time.Time) uint32 { return uint32(max(1, min(t.Unix()/86400, 1<<31))) }

// revealIndex is the index of one agent. The zero value has no folder and
// remembers nothing.
type revealIndex struct {
	dir    string
	logger *slog.Logger

	mu     sync.Mutex
	data   *revealIndexData // while a scan runs
	scans  int
	busy   [revealIndexMaxRules]int
	forget bool // remove instead of saving when the last scan ends
}

func (ix *revealIndex) path() string { return filepath.Join(ix.dir, revealIndexName) }

// exists is for the server, which asks for the index to be removed once Reveal
// no longer covers this endpoint.
func (ix *revealIndex) exists() bool {
	if ix == nil || ix.dir == "" {
		return false
	}
	_, err := os.Lstat(ix.path())
	return err == nil
}

// remove deletes the index, after the scans that are running.
func (ix *revealIndex) remove() error {
	if ix == nil || ix.dir == "" {
		return nil
	}
	ix.mu.Lock()
	defer ix.mu.Unlock()
	ix.forget = ix.scans > 0
	return os.RemoveAll(ix.dir)
}

// expire deletes an index that no scan has used for a long time.
func (ix *revealIndex) expire(now time.Time) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	if ix.dir == "" || ix.scans > 0 {
		return
	}
	if fi, err := os.Lstat(ix.path()); err == nil && now.Sub(fi.ModTime()) > revealIndexKeepDays*24*time.Hour {
		_ = os.RemoveAll(ix.dir)
	}
}

// revealIndexScan is one scan's use of the index. A nil one remembers nothing.
type revealIndexScan struct {
	ix     *revealIndex
	slot   int // -1: a scan whose outcomes are not kept
	ignore bool
	today  uint32
	met    []uint64 // the files this scan met, a bit for each
	fs     revealFS
}

// begin loads the index for a scan. The outcomes of a quick search are not
// kept: it is asked once, and what it looks for can be the sensitive part.
func (ix *revealIndex) begin(job proto.RevealJob, keep bool) *revealIndexScan {
	if ix == nil || ix.dir == "" {
		return nil
	}
	ix.mu.Lock()
	defer ix.mu.Unlock()
	now := time.Now()
	if ix.data == nil {
		data, err := readRevealIndex(ix.path(), now)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				ix.logger.Warn("the reveal index was discarded; this scan reads every file", "error", err)
			}
			data = newRevealIndexData()
		}
		ix.data, ix.forget = data, false
	}
	ix.scans++
	s := &revealIndexScan{ix: ix, slot: -1, ignore: job.Full, today: revealDay(now)}
	if keep {
		s.slot = ix.data.slotFor(job, s.today, &ix.busy)
	}
	if s.slot >= 0 {
		ix.busy[s.slot]++
	}
	return s
}

// revealPrint covers all of a job that decides what one file comes to. Where a
// rule looks is not part of it: the walk decides that every time.
func revealPrint(job proto.RevealJob) [16]byte {
	raw, _ := json.Marshal(struct {
		Version  int
		Patterns []proto.RevealPattern
		Min      int
		Pairs    []proto.RevealPair
		Groups   []proto.RevealGroup
		Snippets bool
		Max      int64
	}{revealSearchVersion, job.Patterns, max(job.MinMatches, 1), job.RequirePairs, job.PatternGroups, job.Snippets, revealMaxSize(job, false)})
	return short(raw)
}

func short(b []byte) (out [16]byte) {
	sum := sha256.Sum256(b)
	copy(out[:], sum[:])
	return out
}

// slotFor finds the rule's place, or gives it one: its own when the rule was
// edited, a free one, or that of the rule not used for the longest time. -1
// when scans that are running hold them all.
func (d *revealIndexData) slotFor(job proto.RevealJob, today uint32, busy *[revealIndexMaxRules]int) int {
	rule, print := short([]byte(job.RuleID)), revealPrint(job)
	take := -1
	for i, s := range d.slots {
		if s.used != 0 && s.rule == rule && s.print == print {
			if s.used != today {
				d.slots[i].used, d.dirty = today, true
			}
			return i
		}
		if busy[i] > 0 {
			continue
		}
		if s.used != 0 && s.rule == rule {
			take = i
			d.slots[i].used = 0 // free, and so the first choice
		} else if take < 0 || s.used < d.slots[take].used {
			take = i
		}
	}
	if take >= 0 {
		d.clearSlot(take)
		d.slots[take] = revealRuleSlot{rule: rule, print: print, used: today}
		d.dirty = true
	}
	return take
}

func (d *revealIndexData) clearSlot(slot int) {
	d.slots[slot] = revealRuleSlot{}
	for i := range d.files {
		d.clearOutcome(int32(i), slot)
	}
}

func (d *revealIndexData) clearOutcome(file int32, slot int) {
	r := &d.files[file]
	if r.rules&(1<<slot) == 0 {
		return
	}
	r.rules &^= 1 << slot
	at := revealAt{file, uint8(slot)}
	if o, ok := d.unclean[at]; ok {
		d.size -= o.size()
		delete(d.unclean, at)
	}
	d.dirty = true
}

func (d *revealIndexData) clearFile(file int32) {
	for slot := 0; d.files[file].rules != 0; slot++ {
		d.clearOutcome(file, slot)
	}
}

func (d *revealIndexData) key(path string) [16]byte {
	return short(append(d.salt[:len(d.salt):len(d.salt)], path...))
}

// revealKnown is what the index knows about a file as it is now.
type revealKnown struct {
	sum     string
	binary  bool
	outcome *revealOutcome // of the scan's own rule; nil if it is not known
}

// lookup says what is known about the file, or false when it has to be read.
func (s *revealIndexScan) lookup(path string) (known revealKnown, ok bool) {
	if s == nil || s.ignore {
		return known, false
	}
	s.ix.mu.Lock()
	d := s.ix.data
	at, ok := d.byKey[d.key(path)]
	s.ix.mu.Unlock()
	if !ok {
		return known, false
	}
	state, ok := s.fs.stateAt(path)
	if !ok {
		return known, false
	}
	s.ix.mu.Lock()
	defer s.ix.mu.Unlock()
	r := &d.files[at]
	// Another scan may have changed the entry, or given its place away.
	if r.dropped || r.state != state || r.key != d.key(path) {
		return known, false
	}
	s.meet(at)
	known = revealKnown{sum: hexSum(r.sum), binary: r.flags&revealBinary != 0}
	if s.slot >= 0 && r.rules&(1<<s.slot) != 0 {
		o, unclean := d.unclean[revealAt{at, uint8(s.slot)}]
		if !unclean {
			o.ok = true
		}
		known.outcome = &o
	}
	return known, true
}

// meet notes that a file is still there. The caller holds the lock.
func (s *revealIndexScan) meet(at int32) {
	for int(at/64) >= len(s.met) {
		s.met = append(s.met, 0)
	}
	s.met[at/64] |= 1 << (at % 64)
	if r := &s.ix.data.files[at]; r.seen != s.today {
		r.seen, s.ix.data.dirty = s.today, true
	}
}

// store remembers a file that was read. outcome is nil when it is not to be
// relied on, such as a document that ran out of time.
func (s *revealIndexScan) store(path string, kind uint8, doc revealDoc, outcome *revealOutcome) {
	if s == nil || !doc.steady {
		return
	}
	s.ix.mu.Lock()
	defer s.ix.mu.Unlock()
	d := s.ix.data
	key := d.key(path)
	at, ok := d.byKey[key]
	if !ok {
		if at, ok = d.place(); !ok {
			return // full
		}
		d.files[at] = revealRecord{key: key, state: doc.state, sum: doc.sum, kind: kind}
		d.byKey[key] = at
	}
	r := &d.files[at]
	if r.state != doc.state || r.sum != doc.sum {
		d.clearFile(at)
		r.state, r.sum, r.flags = doc.state, doc.sum, 0
	}
	if doc.binary {
		r.flags |= revealBinary
	}
	d.dirty = true
	s.meet(at)
	if s.slot < 0 {
		return
	}
	d.clearOutcome(at, s.slot)
	if outcome == nil {
		return
	}
	if !outcome.clean() {
		for _, f := range outcome.found {
			if len(f.snippet) > revealIndexMaxSnippet {
				return
			}
		}
		if d.size+outcome.size() > revealIndexMaxFindings {
			return
		}
		d.unclean[revealAt{at, uint8(s.slot)}] = *outcome
		d.size += outcome.size()
	}
	r.rules |= 1 << s.slot
}

// place returns room for one more file. In a full index, a file of which only
// the hash is known makes way.
func (d *revealIndexData) place() (int32, bool) {
	if len(d.files) < revealIndexMaxFiles {
		d.files = append(d.files, revealRecord{})
		return int32(len(d.files) - 1), true
	}
	if !d.looked {
		d.looked = true
		for i, r := range d.files {
			if r.rules == 0 {
				d.spare = append(d.spare, int32(i))
			}
		}
	}
	for len(d.spare) > 0 {
		at := d.spare[len(d.spare)-1]
		d.spare = d.spare[:len(d.spare)-1]
		if r := d.files[at]; r.rules == 0 {
			if !r.dropped {
				delete(d.byKey, r.key)
			}
			return at, true
		}
	}
	return 0, false
}

// end saves the index. A scan that looked everywhere its rule does also takes
// away what the rule knew of files it did not meet: they are gone, or the rule
// no longer covers them.
func (s *revealIndexScan) end(complete bool) {
	if s == nil {
		return
	}
	ix := s.ix
	ix.mu.Lock()
	defer ix.mu.Unlock()
	d := ix.data
	if s.slot >= 0 {
		ix.busy[s.slot]--
		for i := range d.files {
			met := i/64 < len(s.met) && s.met[i/64]&(1<<(i%64)) != 0
			if r := &d.files[i]; complete && !met && r.rules&(1<<s.slot) != 0 {
				d.clearOutcome(int32(i), s.slot)
				if r.rules == 0 {
					delete(d.byKey, r.key)
					r.dropped = true
				}
			}
		}
	}
	if ix.scans--; ix.scans == 0 {
		ix.data = nil
	}
	if ix.forget {
		if ix.scans == 0 {
			ix.forget = false
			_ = os.RemoveAll(ix.dir)
		}
		return
	}
	var err error
	if d.dirty {
		err = ix.save(d)
	} else {
		now := time.Now() // expire looks at the file's date
		err = os.Chtimes(ix.path(), now, now)
	}
	if err != nil {
		ix.logger.Warn("the reveal index could not be saved; the next scan reads more files again", "error", err)
	}
}

func (ix *revealIndex) save(d *revealIndexData) error {
	if err := makeAdminDir(ix.dir); err != nil {
		return err
	}
	// Nothing but the index belongs here; what else there is, a write that
	// was cut off has left.
	if entries, err := os.ReadDir(ix.dir); err == nil {
		for _, e := range entries {
			if e.Name() != revealIndexName {
				_ = os.Remove(filepath.Join(ix.dir, e.Name()))
			}
		}
	}
	if err := writeSecretFile(ix.path(), d.encode()); err != nil {
		return err
	}
	d.dirty = false
	return nil
}

// revealFileBytes is what one file takes in the index.
const revealFileBytes = 16 + 16 + 32 + 8 + 4 + 1 + 1

func (d *revealIndexData) encode() []byte {
	le := binary.LittleEndian
	b := make([]byte, 0, len(revealIndexMagic)+revealIndexMaxRules*36+len(d.files)*revealFileBytes+d.size+128)
	b = append(b, revealIndexMagic...)
	b = append(b, d.salt[:]...)
	for _, v := range revealKindVersions {
		b = le.AppendUint16(b, v)
	}
	for _, s := range d.slots {
		b = append(append(b, s.rule[:]...), s.print[:]...)
		b = le.AppendUint32(b, s.used)
	}
	places, n := make([]uint32, len(d.files)), uint32(0)
	countAt := len(b)
	b = le.AppendUint32(b, 0)
	for i, r := range d.files {
		if r.dropped {
			continue
		}
		places[i] = n
		n++
		b = append(append(append(b, r.key[:]...), r.state[:]...), r.sum[:]...)
		b = le.AppendUint64(b, r.rules)
		b = le.AppendUint32(b, r.seen)
		b = append(b, r.kind, r.flags)
	}
	le.PutUint32(b[countAt:], n)
	b = le.AppendUint32(b, uint32(len(d.unclean)))
	for at, o := range d.unclean {
		b = le.AppendUint32(b, places[at.file])
		var flags uint8
		if o.ok {
			flags |= 1
		}
		if o.unreadable {
			flags |= 2
		}
		b = append(b, at.slot, flags)
		b = le.AppendUint16(b, uint16(len(o.found)))
		for _, f := range o.found {
			b = le.AppendUint16(b, f.pattern)
			b = le.AppendUint32(b, f.count)
			b = le.AppendUint32(b, f.confirmed)
			b = le.AppendUint16(b, uint16(len(f.snippet)))
			b = append(b, f.snippet...)
		}
	}
	sum := sha256.Sum256(b)
	return append(b, sum[:]...)
}

var errRevealIndexDamaged = errors.New("the file is damaged")

func readRevealIndex(path string, now time.Time) (*revealIndexData, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > revealIndexMaxBytes || fi.Size() < sha256.Size {
		return nil, errRevealIndexDamaged
	}
	raw := make([]byte, fi.Size())
	if _, err := f.ReadAt(raw, 0); err != nil {
		return nil, err
	}
	body, sum := raw[:len(raw)-sha256.Size], raw[len(raw)-sha256.Size:]
	if have := sha256.Sum256(body); !bytes.Equal(have[:], sum) {
		return nil, errRevealIndexDamaged
	}
	return decodeRevealIndex(body, now)
}

// revealBytes takes a damaged file apart without going past its end.
type revealBytes struct {
	b   []byte
	bad bool
}

func (r *revealBytes) take(n int) []byte {
	if r.bad || n > len(r.b) {
		r.bad = true
		return make([]byte, n)
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}
func (r *revealBytes) u8() uint8   { return r.take(1)[0] }
func (r *revealBytes) u16() uint16 { return binary.LittleEndian.Uint16(r.take(2)) }
func (r *revealBytes) u32() uint32 { return binary.LittleEndian.Uint32(r.take(4)) }
func (r *revealBytes) u64() uint64 { return binary.LittleEndian.Uint64(r.take(8)) }

// decodeRevealIndex leaves out what is too old, and the outcomes of a reader
// that has another version now.
func decodeRevealIndex(body []byte, now time.Time) (*revealIndexData, error) {
	r := &revealBytes{b: body}
	if string(r.take(len(revealIndexMagic))) != revealIndexMagic {
		return nil, errors.New("it is of another version")
	}
	today := revealDay(now)
	old := func(day uint32) bool { return day > today+1 || today-min(day, today) > revealIndexKeepDays }
	d := &revealIndexData{unclean: map[revealAt]revealOutcome{}}
	copy(d.salt[:], r.take(16))
	var same [revealKinds]bool
	for i, v := range revealKindVersions {
		same[i] = r.u16() == v
	}
	var live uint64
	for i := range d.slots {
		s := &d.slots[i]
		copy(s.rule[:], r.take(16))
		copy(s.print[:], r.take(16))
		if s.used = r.u32(); s.used == 0 || old(s.used) {
			*s = revealRuleSlot{}
			continue
		}
		live |= 1 << i
	}
	n := r.u32()
	if r.bad || n > revealIndexMaxFiles || int(n)*revealFileBytes > len(r.b) {
		return nil, errRevealIndexDamaged
	}
	d.files = make([]revealRecord, n)
	d.byKey = make(map[[16]byte]int32, n)
	for i := range d.files {
		f := &d.files[i]
		copy(f.key[:], r.take(16))
		copy(f.state[:], r.take(16))
		copy(f.sum[:], r.take(32))
		f.rules, f.seen, f.kind, f.flags = r.u64()&live, r.u32(), r.u8(), r.u8()
		if f.kind >= revealKinds {
			return nil, errRevealIndexDamaged
		}
		if !same[f.kind] {
			f.rules, f.flags = 0, 0
		}
		if _, twice := d.byKey[f.key]; twice || old(f.seen) {
			f.rules, f.dropped = 0, true
			continue
		}
		d.byKey[f.key] = int32(i)
	}
	for left := r.u32(); left > 0 && !r.bad; left-- {
		file, slot, flags, count := r.u32(), r.u8(), r.u8(), r.u16()
		o := revealOutcome{ok: flags&1 != 0, unreadable: flags&2 != 0}
		for ; count > 0 && !r.bad; count-- {
			f := revealFound{pattern: r.u16(), count: r.u32(), confirmed: r.u32()}
			f.snippet = string(r.take(int(r.u16())))
			o.found = append(o.found, f)
		}
		if r.bad || file >= n || slot >= revealIndexMaxRules {
			return nil, errRevealIndexDamaged
		}
		at := revealAt{int32(file), slot}
		if _, twice := d.unclean[at]; twice {
			return nil, errRevealIndexDamaged
		}
		if d.files[file].rules&(1<<slot) != 0 {
			d.unclean[at] = o
			d.size += o.size()
		}
	}
	if r.bad || len(r.b) > 0 {
		return nil, errRevealIndexDamaged
	}
	return d, nil
}

// removeRevealIndex handles the server's request to delete the index.
func (a *Agent) removeRevealIndex() proto.AgentCommandResult {
	if err := a.revealIndex.remove(); err != nil {
		return proto.AgentCommandResult{Error: "the Reveal index could not be deleted: " + err.Error()}
	}
	return proto.AgentCommandResult{OK: true, Output: "the Reveal index is deleted"}
}

// revealIsQuick: the server makes a quick search a rule of its own, by this
// name, for a day.
func revealIsQuick(job proto.RevealJob) bool {
	return strings.HasPrefix(job.RuleID, proto.RevealQuickPrefix)
}
