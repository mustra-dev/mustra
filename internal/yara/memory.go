package yara

// maxMemorySpan is the longest stretch of a process that a function such as
// hash.md5 may read.
const maxMemorySpan = 16 << 20

// maxMemoryMatches is how many string matches are kept for one process,
// over all rules. Memory full of one repeated value would otherwise fill
// the agent's own.
const maxMemoryMatches = 1_000_000

// MemoryScan matches rules against a process, whose memory is too large to
// hold at once. Strings are searched for window by window; when all of it
// has been seen, the conditions are evaluated once for the whole process,
// with addresses where a file has offsets.
//
// Conditions that need a file are not refused here but undefined: filesize,
// and functions over the whole file. Rules that read a file's headers are
// for the caller to leave out; see Ruleset.ReadsFile.
type MemoryScan struct {
	sets  []*Ruleset
	rules map[string]*memoryRule
	left  int // matches that may still be kept
	read  func(addr uint64, b []byte) bool
}

type memoryRule struct {
	r      *Rule
	found  [][]strMatch
	budget []int
	reason string
}

// NewMemoryScan starts on one process. read fills b with what is at addr,
// and is used for the few places a condition reads directly.
func NewMemoryScan(sets []*Ruleset, read func(addr uint64, b []byte) bool) *MemoryScan {
	m := &MemoryScan{sets: sets, rules: map[string]*memoryRule{}, left: maxMemoryMatches, read: read}
	for _, rs := range sets {
		for _, r := range rs.all {
			if m.rules[r.key] == nil {
				mr := &memoryRule{r: r, found: make([][]strMatch, len(r.strs)), budget: make([]int, len(r.strs))}
				for i := range mr.budget {
					mr.budget[i] = hexBudget
				}
				m.rules[r.key] = mr
			}
		}
	}
	return m
}

// Window searches one stretch of memory. addr is where data starts; only
// matches that start within the core bytes after the first lead bytes
// count, so that windows can overlap without anything being found twice.
// Windows must come in ascending order.
func (m *MemoryScan) Window(addr int64, data []byte, lead, core int, stop func() bool) {
	b := NewBuffer(data)
	for _, mr := range m.rules {
		for i, s := range mr.r.strs {
			if mr.reason != "" || len(mr.found[i]) >= MaxMatchesPerString {
				continue
			}
			if stop != nil && stop() {
				return
			}
			found := b.find(s, &mr.budget[i])
			if mr.budget[i] <= 0 {
				mr.reason = reasonHex
			}
			for _, f := range found {
				if f.off < lead || f.off >= lead+core || len(mr.found[i]) >= MaxMatchesPerString {
					continue
				}
				if m.left--; m.left < 0 {
					mr.reason = reasonMatches
					break
				}
				mr.found[i] = append(mr.found[i], strMatch{off: int(addr) + f.off, n: f.n})
			}
		}
	}
}

// prepare gives a rule's evaluation the matches collected for it.
func (m *MemoryScan) prepare(c *evalCtx, r *Rule) {
	mr := m.rules[r.key]
	c.matches, c.abort = mr.found, mr.reason
	for i := range c.searched {
		c.searched[i] = true
	}
}

// Finish evaluates the rules, giving a result for each ruleset. The matches
// name addresses and carry no data.
func (m *MemoryScan) Finish(opt ScanOptions) []Result {
	b := &Buffer{mem: m}
	out := make([]Result, len(m.sets))
	for i, rs := range m.sets {
		out[i] = rs.ScanBuffer(b, opt)
	}
	return out
}
