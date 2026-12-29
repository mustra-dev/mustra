package yara

import (
	"bytes"
	"encoding/base64"
	"sort"
)

// Level is what this build's engine understands. It is raised when a rule
// that used to be refused is accepted, so that a server can tell which
// endpoints would refuse it: 2 added the xor, base64 and base64wide string
// modifiers; 3 added loops, references between rules, private and global
// rules, modules, text operators, decimal numbers and "defined"; 4 added the
// signatures, the linker's mark and the delayed imports of the pe module, and
// elf.import_md5.
const Level = 4

// Level is the lowest engine level that evaluates the rule, together with
// the rules it uses.
func (r *Rule) Level() int { return r.level }

const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

func widen(b []byte) []byte {
	w := make([]byte, 0, len(b)*2)
	for _, c := range b {
		w = append(w, c, 0)
	}
	return w
}

// base64Patterns are the byte sequences a base64 string is searched as: its
// encodings at each of the three places it can start within a group, for the
// ascii and wide forms, as they are and widened. That is at most twelve.
func (s *stringDef) base64Patterns() [][]byte {
	var plain, out [][]byte
	if s.ascii {
		plain = append(plain, s.text)
	}
	if s.wide {
		plain = append(plain, widen(s.text))
	}
	for _, p := range plain {
		for _, enc := range base64Permutations(p, s.alphabet) {
			if s.base64 {
				out = append(out, enc)
			}
			if s.base64wide {
				out = append(out, widen(enc))
			}
		}
	}
	return out
}

// base64Permutations encodes text behind 0, 1 and 2 unknown bytes and drops
// the characters that depend on what surrounds it, exactly as libyara does
// (libyara/base64.c).
func base64Permutations(text []byte, alphabet string) [][]byte {
	// NewEncoding refuses an alphabet with repeated characters, which YARA
	// allows, so the standard encoding is translated instead.
	var table [256]byte
	for i := range base64Alphabet {
		table[base64Alphabet[i]] = alphabet[i]
	}
	var out [][]byte
	for lead := range 3 {
		if lead == 1 && len(text) == 1 {
			continue // nothing is left of it once both ends are dropped
		}
		raw := append(bytes.Repeat([]byte{'A'}, lead), text...)
		enc := []byte(base64.RawStdEncoding.EncodeToString(raw))
		if len(raw)%3 != 0 {
			enc = enc[:len(enc)-1]
		}
		if lead > 0 {
			enc = enc[lead+1:]
		}
		for i, c := range enc {
			enc[i] = table[c]
		}
		out = append(out, enc)
	}
	return out
}

// deltas is each byte of the data XORed with the next one.
func deltas(b []byte) []byte {
	if len(b) < 2 {
		return nil
	}
	out := make([]byte, len(b)-1)
	for i := range out {
		out[i] = b[i] ^ b[i+1]
	}
	return out
}

func (sc *Buffer) deltas() []byte {
	if sc.delta == nil {
		sc.delta = deltas(sc.data)
	}
	return sc.delta
}

// findXor finds pat under any single-byte key from lo to hi. XORing two
// neighbouring bytes cancels the key, so one search over the deltas finds
// every key at once; searching for up to 256 encoded patterns would read
// each file that many times.
func (sc *Buffer) findXor(pat []byte, lo, hi byte, fullword, wide bool, out []strMatch) []strMatch {
	hay, needle := sc.deltas(), deltas(pat)
	for from := 0; from <= len(sc.data)-len(pat) && len(out) < MaxMatchesPerString; {
		i := bytes.Index(hay[from:], needle)
		if i < 0 {
			break
		}
		at := from + i
		key := sc.data[at] ^ pat[0]
		// The neighbours are judged as they are in the file, not decoded,
		// which is what libyara does.
		if key >= lo && key <= hi && (!fullword || isFullword(sc.data, at, at+len(pat), wide)) {
			out = append(out, strMatch{at, len(pat)})
		}
		from = at + 1
	}
	return out
}

// inOrder sorts the matches of a string's several forms by offset, which is
// what @a[i] counts by, keeping the longest where two start together.
func inOrder(m []strMatch) []strMatch {
	sort.SliceStable(m, func(i, j int) bool { return m[i].off < m[j].off || m[i].off == m[j].off && m[i].n > m[j].n })
	out := m[:0]
	for _, x := range m {
		if len(out) == 0 || out[len(out)-1].off != x.off {
			out = append(out, x)
		}
	}
	return out
}
