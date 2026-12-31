package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// failureText is an error as a text column can take it, at most n bytes long.
// An error can quote what another system answered, in any encoding and cut
// anywhere, and Postgres refuses text that is not UTF-8 or holds a NUL. A
// failure that cannot be recorded is worse than one with a character missing:
// what failed goes on looking healthy.
func failureText(s string, n int) string {
	s = storableText(s)
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// storableText is output as a text column can take it. What a command printed
// can hold a NUL (/proc/1/cmdline does), and an outcome refused for that leaves
// what it belongs to looking as if it never ended.
func storableText(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
}

// storableJSON is valid JSON as a jsonb column can take it: without the NULs in
// its strings, which are escapes there.
func storableJSON(data []byte) []byte {
	const nul = `\u0000`
	if !bytes.Contains(data, []byte(nul)) {
		return data
	}
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' || i+1 == len(data) {
			out = append(out, data[i])
			continue
		}
		if bytes.HasPrefix(data[i:], []byte(nul)) {
			i += len(nul) - 1
			continue
		}
		// An escape is taken whole, or the second half of an escaped
		// backslash would start one of its own.
		out = append(out, data[i], data[i+1])
		i++
	}
	return out
}

// makeStorable is storableText for the texts of an event or finding. They hold
// what anybody on an endpoint wrote, and one that is refused takes the rest of
// its batch with it.
func makeStorable(texts ...*string) {
	for _, t := range texts {
		*t = storableText(*t)
	}
}

// maxIndexedText leaves room for the other columns and the hash in the 2,704
// bytes that a Postgres index takes at most.
const maxIndexedText = 2400

// indexedText is s as an indexed column can take it. What is cut from it is
// replaced by a hash, so that two long values stay two.
func indexedText(s string) string {
	if len(s) <= maxIndexedText {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	return strings.ToValidUTF8(s[:maxIndexedText], "") + "… (sha256 " + hex.EncodeToString(sum[:]) + ")"
}
