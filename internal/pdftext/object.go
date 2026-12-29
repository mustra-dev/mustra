package pdftext

import (
	"bytes"
	"strconv"
)

// PDF objects, as far as text needs them. A parsed value is one of: nil,
// bool, float64, str, name, ref, array, dict, or op (a bare word, which is an
// operator in a content stream).
type (
	str   string
	name  string
	op    string
	array []any
	dict  map[name]any
	ref   int
)

const (
	maxDepth = 32
	// maxNodes bounds the values in one object: an object of a few megabytes
	// of "[[[]]]" is not a page.
	maxNodes = 200_000
)

type lexer struct {
	b     []byte
	pos   int
	nodes int
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\f' || c == 0
}

func isDelim(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	}
	return false
}

func (l *lexer) skipSpace() {
	for l.pos < len(l.b) {
		c := l.b[l.pos]
		if c == '%' {
			for l.pos < len(l.b) && l.b[l.pos] != '\n' && l.b[l.pos] != '\r' {
				l.pos++
			}
			continue
		}
		if !isSpace(c) {
			return
		}
		l.pos++
	}
}

// end marks where there is no further value: the end of the data, or a
// closing bracket the caller did not expect.
type end struct{}

// value parses the next value. In a content stream references do not exist,
// so "1 0 R" is only read as one when refs is set.
func (l *lexer) value(depth int, refs bool) any {
	l.skipSpace()
	l.nodes++
	if l.pos >= len(l.b) || depth > maxDepth || l.nodes > maxNodes {
		l.pos = len(l.b)
		return end{}
	}
	switch c := l.b[l.pos]; {
	case c == '/':
		l.pos++
		return l.name()
	case c == '(':
		l.pos++
		return l.literal()
	case c == '<':
		if l.pos+1 < len(l.b) && l.b[l.pos+1] == '<' {
			l.pos += 2
			return l.dict(depth, refs)
		}
		l.pos++
		return l.hex()
	case c == '[':
		l.pos++
		out := array{}
		for {
			l.skipSpace()
			if l.pos < len(l.b) && l.b[l.pos] == ']' {
				l.pos++
				return out
			}
			v := l.value(depth+1, refs)
			if _, done := v.(end); done {
				return out
			}
			out = append(out, v)
		}
	case c == '+' || c == '-' || c == '.' || (c >= '0' && c <= '9'):
		return l.number(refs)
	case isDelim(c):
		// A stray closing bracket. Step over it so that parsing moves on.
		l.pos++
		return end{}
	}
	start := l.pos
	for l.pos < len(l.b) && !isSpace(l.b[l.pos]) && !isDelim(l.b[l.pos]) {
		l.pos++
	}
	switch word := string(l.b[start:l.pos]); word {
	case "true":
		return true
	case "false":
		return false
	case "null":
		return nil
	default:
		return op(word)
	}
}

func (l *lexer) dict(depth int, refs bool) any {
	out := dict{}
	for {
		l.skipSpace()
		if l.pos >= len(l.b) {
			return out
		}
		if l.b[l.pos] == '>' {
			l.pos = min(l.pos+2, len(l.b))
			return out
		}
		key, ok := l.value(depth+1, refs).(name)
		if !ok {
			if l.pos >= len(l.b) {
				return out
			}
			continue // damaged; look for the next key
		}
		l.skipSpace()
		if l.pos < len(l.b) && l.b[l.pos] == '>' {
			continue
		}
		v := l.value(depth+1, refs)
		if _, done := v.(end); done {
			continue
		}
		out[key] = v
	}
}

func (l *lexer) name() name {
	start := l.pos
	escaped := false
	for l.pos < len(l.b) && !isSpace(l.b[l.pos]) && !isDelim(l.b[l.pos]) {
		escaped = escaped || l.b[l.pos] == '#'
		l.pos++
	}
	raw := l.b[start:l.pos]
	if !escaped {
		return name(raw)
	}
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '#' && i+2 < len(raw) {
			hi, ok1 := unhex(raw[i+1])
			lo, ok2 := unhex(raw[i+2])
			if ok1 && ok2 {
				out = append(out, hi<<4|lo)
				i += 2
				continue
			}
		}
		out = append(out, raw[i])
	}
	return name(out)
}

// number reads a number, or a reference when two integers and an R follow.
func (l *lexer) number(refs bool) any {
	n, isInt := l.plainNumber()
	if !refs || !isInt || n < 0 || n > 1<<31-1 {
		return n
	}
	at := l.pos
	l.skipSpace()
	if l.pos > at && l.pos < len(l.b) && l.b[l.pos] >= '0' && l.b[l.pos] <= '9' {
		if _, ok := l.plainNumber(); ok {
			l.skipSpace()
			if l.pos < len(l.b) && l.b[l.pos] == 'R' && (l.pos+1 == len(l.b) || isSpace(l.b[l.pos+1]) || isDelim(l.b[l.pos+1])) {
				l.pos++
				return ref(int(n))
			}
		}
	}
	l.pos = at
	return n
}

func (l *lexer) plainNumber() (float64, bool) {
	start := l.pos
	isInt := true
	for l.pos < len(l.b) {
		c := l.b[l.pos]
		if c == '.' || c == '-' || c == '+' {
			isInt = isInt && c != '.' && l.pos == start
		} else if c < '0' || c > '9' {
			break
		}
		l.pos++
	}
	word := l.b[start:l.pos]
	if len(word) > 64 {
		word = word[:64]
	}
	f, err := strconv.ParseFloat(string(word), 64)
	if err != nil {
		return 0, false
	}
	return f, isInt
}

func (l *lexer) literal() str {
	var out []byte
	nested := 1
	for l.pos < len(l.b) {
		c := l.b[l.pos]
		l.pos++
		switch c {
		case '(':
			nested++
		case ')':
			if nested--; nested == 0 {
				return str(out)
			}
		case '\\':
			if l.pos >= len(l.b) {
				return str(out)
			}
			c = l.b[l.pos]
			l.pos++
			switch c {
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			case 'b':
				c = '\b'
			case 'f':
				c = '\f'
			case '\r': // a line continued
				if l.pos < len(l.b) && l.b[l.pos] == '\n' {
					l.pos++
				}
				continue
			case '\n':
				continue
			case '0', '1', '2', '3', '4', '5', '6', '7':
				v := c - '0'
				for i := 0; i < 2 && l.pos < len(l.b) && l.b[l.pos] >= '0' && l.b[l.pos] <= '7'; i++ {
					v = v<<3 | (l.b[l.pos] - '0')
					l.pos++
				}
				c = v
			}
		}
		out = append(out, c)
	}
	return str(out)
}

func (l *lexer) hex() str {
	var out []byte
	var hi byte
	half := false
	for l.pos < len(l.b) {
		c := l.b[l.pos]
		l.pos++
		if c == '>' {
			break
		}
		v, ok := unhex(c)
		if !ok {
			continue
		}
		if half {
			out = append(out, hi<<4|v)
		}
		hi, half = v, !half
	}
	if half {
		out = append(out, hi<<4)
	}
	return str(out)
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// hasWord reports whether word is next, and steps over it.
func (l *lexer) hasWord(word string) bool {
	l.skipSpace()
	if !bytes.HasPrefix(l.b[l.pos:], []byte(word)) {
		return false
	}
	l.pos += len(word)
	return true
}
