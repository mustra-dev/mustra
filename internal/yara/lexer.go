// Package yara compiles and evaluates a documented subset of the YARA rule
// language in pure Go.
//
// The agent is built with CGO_ENABLED=0, so libyara (and every Go binding
// to it) is out, and no pure-Go YARA implementation was maintained well
// enough, under a permissive licence, to put on every managed endpoint.
// This package implements the part of the language that real-world file
// rules use, and refuses the rest at compile time with a line and column:
// a rule that compiled but silently evaluated differently from libyara
// would be worse than one that was refused.
//
// Supported:
//
//   - rule names, tags and meta (string, integer and boolean values)
//   - text strings with the nocase, wide, ascii, fullword, private, xor,
//     xor(min-max), base64 and base64wide modifiers (the last two also with
//     an alphabet of their own), and the escapes \" \\ \t \n \r \xNN
//   - hex strings with ?? and nibble wildcards (A? ?B), ~ negation,
//     jumps [n] [n-m] [n-] [-] and alternatives ( AB | CD ?? )
//   - regular expression strings /.../is with nocase, ascii, fullword and
//     private, evaluated by Go's RE2 engine (see below)
//   - conditions: and, or, not, defined, parentheses, true, false, integer
//     and decimal arithmetic (+ - * \ % & | ^ << >> ~ and unary minus),
//     comparisons, $a, #a, @a[i], !a[i], $a at n, $a in (lo..hi), filesize,
//     N/any/all/none of them, N/any/all/none of ($a*, $b), and
//     uint8/16/32, int8/16/32 and their "be" variants
//   - loops: for N/any/all/none of ($a*, $b) : ( $ at 0 ... # @ ! ), and
//     for N/any/all/none x in a range, a list of numbers or texts, or an
//     array or dictionary of a module
//   - texts, from modules and literals: comparisons, contains, startswith,
//     endswith, iequals, matches /.../ and the forms that ignore case
//   - references to rules defined earlier in the same text, one by one or
//     as N/any/all/none of (Rule*, other); private and global rules
//   - import of the math and hash modules, and of pe and elf except the
//     fields listed as missing in peModule and elfModule
//
// Refused, with a reason: include, other modules and module fields, sets
// with "in" or "at" after them, entrypoint, #a in a range, external
// variables, wide regular expressions, percentages in "of" expressions and
// hex bytes above 0x7F in regular expressions.
//
// A condition that needs more than stepBudget steps on some file is
// abandoned there and the rule reported as not evaluated. It is never
// reported as not matching.
//
// Differences from libyara worth knowing: regular expressions use RE2, so
// backreferences and lookaround do not compile and are refused; RE2
// matches are leftmost-first and non-overlapping, so #a for a regex can
// be lower than libyara's count; text and hex strings are matched at every
// offset as libyara does. At most MaxMatchesPerString matches are counted
// per string.
package yara

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type tokKind int

const (
	tEOF tokKind = iota
	tIdent
	tKeyword
	tStringID // $a, $, $a*
	tCount    // #a
	tOffset   // @a
	tLength   // !a
	tText     // "..."
	tHex      // { ... } in the strings section
	tRegex    // /.../flags
	tInt
	tFloat
	tPunct
)

type token struct {
	kind tokKind
	text string  // identifier, keyword, punctuation, raw hex body, regex body
	val  int64   // tInt
	fval float64 // tFloat
	str  []byte  // decoded tText
	flag string  // regex flags
	line int
	col  int
	off  int // byte offset in the source
	end  int // byte offset just past the token
}

var keywords = map[string]bool{
	"rule": true, "private": true, "global": true, "meta": true, "strings": true, "condition": true,
	"import": true, "include": true, "and": true, "or": true, "not": true, "any": true, "all": true,
	"none": true, "of": true, "them": true, "at": true, "in": true, "filesize": true, "entrypoint": true,
	"true": true, "false": true, "for": true, "nocase": true, "wide": true, "ascii": true, "fullword": true,
	"xor": true, "base64": true, "base64wide": true, "contains": true, "icontains": true, "startswith": true,
	"istartswith": true, "endswith": true, "iendswith": true, "iequals": true, "matches": true, "defined": true,
}

// lexer turns source into tokens on demand. The one piece of context it
// needs is whether a { or / follows "=", which is where a hex string or a
// regular expression starts rather than a rule body or a division.
type lexer struct {
	src  string
	pos  int
	line int
	col  int
	prev token
}

func newLexer(src string) *lexer { return &lexer{src: src, line: 1, col: 1} }

func (l *lexer) advance(n int) {
	for i := 0; i < n && l.pos < len(l.src); i++ {
		if l.src[l.pos] == '\n' {
			l.line++
			l.col = 1
		} else {
			l.col++
		}
		l.pos++
	}
}

func (l *lexer) errAt(line, col int, format string, args ...any) *Error {
	return &Error{Line: line, Col: col, Msg: fmt.Sprintf(format, args...)}
}

// skipSpace skips whitespace and comments.
func (l *lexer) skipSpace() *Error {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			l.advance(1)
		case strings.HasPrefix(l.src[l.pos:], "//"):
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.advance(1)
			}
		case strings.HasPrefix(l.src[l.pos:], "/*"):
			line, col := l.line, l.col
			end := strings.Index(l.src[l.pos+2:], "*/")
			if end < 0 {
				return l.errAt(line, col, "unterminated comment")
			}
			l.advance(end + 4)
		default:
			return nil
		}
	}
	return nil
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentChar(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }

func (l *lexer) next() (token, *Error) {
	if err := l.skipSpace(); err != nil {
		return token{}, err
	}
	t := token{line: l.line, col: l.col, off: l.pos}
	if l.pos >= len(l.src) {
		t.kind = tEOF
		t.end = l.pos
		l.prev = t
		return t, nil
	}
	c := l.src[l.pos]
	afterAssign := l.prev.kind == tPunct && l.prev.text == "="
	switch {
	case c == '{' && afterAssign:
		end := strings.IndexByte(l.src[l.pos:], '}')
		if end < 0 {
			return t, l.errAt(t.line, t.col, "unterminated hex string")
		}
		t.kind = tHex
		t.text = l.src[l.pos+1 : l.pos+end]
		l.advance(end + 1)
	case c == '/':
		body, flags, n, err := l.readRegex()
		if err != nil {
			return t, err
		}
		t.kind, t.text, t.flag = tRegex, body, flags
		l.advance(n)
	case c == '"':
		b, n, err := l.readText()
		if err != nil {
			return t, err
		}
		t.kind, t.str = tText, b
		l.advance(n)
	case c == '$' || c == '#' || c == '@' || c == '!':
		if c == '!' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '=' {
			t.kind, t.text = tPunct, "!="
			l.advance(2)
			break
		}
		i := l.pos + 1
		for i < len(l.src) && isIdentChar(l.src[i]) {
			i++
		}
		name := l.src[l.pos+1 : i]
		switch c {
		case '$':
			t.kind = tStringID
			if i < len(l.src) && l.src[i] == '*' {
				i++
			}
			t.text = "$" + l.src[l.pos+1:i]
		case '#':
			t.kind, t.text = tCount, "$"+name
		case '@':
			t.kind, t.text = tOffset, "$"+name
		case '!':
			t.kind, t.text = tLength, "$"+name
		}
		l.advance(i - l.pos)
	case isIdentStart(c):
		i := l.pos
		for i < len(l.src) && isIdentChar(l.src[i]) {
			i++
		}
		word := l.src[l.pos:i]
		t.kind, t.text = tIdent, word
		if keywords[word] {
			t.kind = tKeyword
		}
		l.advance(i - l.pos)
	case c >= '0' && c <= '9' && decimal.MatchString(l.src[l.pos:]):
		lit := decimal.FindString(l.src[l.pos:])
		v, err := strconv.ParseFloat(lit, 64)
		if err != nil {
			return t, l.errAt(t.line, t.col, "invalid number %q", lit)
		}
		t.kind, t.fval = tFloat, v
		l.advance(len(lit))
	case c >= '0' && c <= '9':
		v, n, err := l.readInt()
		if err != nil {
			return t, err
		}
		t.kind, t.val = tInt, v
		l.advance(n)
	default:
		for _, p := range []string{"..", "==", "!=", "<=", ">=", "<<", ">>"} {
			if strings.HasPrefix(l.src[l.pos:], p) {
				t.kind, t.text = tPunct, p
				l.advance(2)
				t.end = l.pos
				l.prev = t
				return t, nil
			}
		}
		if strings.ContainsRune("{}()[]:=,<>+-*\\%&|^~.", rune(c)) {
			t.kind, t.text = tPunct, string(c)
			l.advance(1)
			break
		}
		return t, l.errAt(t.line, t.col, "unexpected character %q", c)
	}
	t.end = l.pos
	l.prev = t
	return t, nil
}

// decimal is a number such as 7.5; "1..3" is a range.
var decimal = regexp.MustCompile(`^[0-9]+\.[0-9]+`)

func (l *lexer) readInt() (int64, int, *Error) {
	s := l.src[l.pos:]
	i := 0
	base := 10
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		base, i = 16, 2
	} else if strings.HasPrefix(s, "0o") {
		base, i = 8, 2
	}
	start := i
	for i < len(s) && (isIdentChar(s[i])) {
		if base == 10 && (s[i] == 'K' || s[i] == 'M') {
			break
		}
		i++
	}
	v, err := strconv.ParseInt(s[start:i], base, 64)
	if err != nil {
		return 0, 0, l.errAt(l.line, l.col, "invalid number %q", s[:i])
	}
	unit, plain := int64(1), v
	if base == 10 && strings.HasPrefix(s[i:], "KB") {
		v, unit = v*1024, 1024
		i += 2
	} else if base == 10 && strings.HasPrefix(s[i:], "MB") {
		v, unit = v*1024*1024, 1024*1024
		i += 2
	}
	if v/unit != plain {
		return 0, 0, l.errAt(l.line, l.col, "the number %s is too large", s[:i])
	}
	if i < len(s) && isIdentChar(s[i]) {
		return 0, 0, l.errAt(l.line, l.col, "invalid number %q", s[:i+1])
	}
	return v, i, nil
}

// readText decodes a double-quoted string, returning its bytes and how
// much source it took.
func (l *lexer) readText() ([]byte, int, *Error) {
	s := l.src[l.pos:]
	var out []byte
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			return out, i + 1, nil
		case '\n':
			return nil, 0, l.errAt(l.line, l.col, "unterminated string")
		case '\\':
			if i+1 >= len(s) {
				return nil, 0, l.errAt(l.line, l.col, "unterminated string")
			}
			i++
			switch s[i] {
			case '"':
				out = append(out, '"')
			case '\\':
				out = append(out, '\\')
			case 't':
				out = append(out, '\t')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 'x':
				if i+2 >= len(s) {
					return nil, 0, l.errAt(l.line, l.col+i, "\\x needs two hex digits")
				}
				v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
				if err != nil {
					return nil, 0, l.errAt(l.line, l.col+i, "\\x needs two hex digits")
				}
				out = append(out, byte(v))
				i += 2
			default:
				return nil, 0, l.errAt(l.line, l.col+i-1, "unknown escape \\%c", s[i])
			}
		default:
			out = append(out, c)
		}
	}
	return nil, 0, l.errAt(l.line, l.col, "unterminated string")
}

// readRegex reads /body/flags. A slash inside a character class or after
// a backslash does not end the expression.
func (l *lexer) readRegex() (string, string, int, *Error) {
	s := l.src[l.pos:]
	inClass := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\n':
			return "", "", 0, l.errAt(l.line, l.col, "unterminated regular expression")
		case '\\':
			i++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if inClass {
				continue
			}
			body := s[1:i]
			if body == "" {
				return "", "", 0, l.errAt(l.line, l.col, "empty regular expression")
			}
			j := i + 1
			for j < len(s) && (s[j] == 'i' || s[j] == 's') {
				j++
			}
			return body, s[i+1 : j], j, nil
		}
	}
	return "", "", 0, l.errAt(l.line, l.col, "unterminated regular expression")
}
