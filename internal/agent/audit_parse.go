package agent

import (
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// auditRecord is one line of auditd's log.
type auditRecord struct {
	At     time.Time
	Fields map[string]string
}

// Fields auditd writes in hex when they hold a space, a quote or anything
// that is not printable. In a SYSCALL record a0 to a3 are numbers instead.
var auditText = map[string]bool{"proctitle": true, "comm": true, "exe": true, "name": true, "cwd": true, "cmd": true, "acct": true,
	"path": true, "dir": true, "key": true, "data": true, "old": true, "new": true, "vm": true, "grp": true, "ocomm": true}

// parseAuditRecord reads a record such as
//
//	type=EXECVE msg=audit(1700000000.123:456): argc=2 a0="ls" a1=2F746D702F612062
//
// into its fields. With types given, records of others are passed over.
func parseAuditRecord(line string, types map[string]bool) (auditRecord, bool) {
	rest := line
	if strings.HasPrefix(rest, "node=") {
		_, rest, _ = strings.Cut(rest, " ")
	}
	typ, rest, ok := strings.Cut(strings.TrimPrefix(rest, "type="), " ")
	if !ok || !strings.Contains(line, "type=") || types != nil && !types[strings.ToUpper(typ)] {
		return auditRecord{}, false
	}
	stamp, rest, ok := strings.Cut(strings.TrimPrefix(rest, "msg=audit("), "):")
	if !ok {
		return auditRecord{}, false
	}
	at, _, _ := strings.Cut(stamp, ":")
	secs, millis, _ := strings.Cut(at, ".")
	s, err := strconv.ParseInt(secs, 10, 64)
	if err != nil {
		return auditRecord{}, false
	}
	ms, _ := strconv.ParseInt(millis, 10, 64)
	rec := auditRecord{At: time.Unix(s, ms*int64(time.Millisecond)).UTC(), Fields: map[string]string{"type": typ}}
	auditFields(rest, typ, rec.Fields)
	return rec, true
}

// auditFields reads name=value pairs. The names of an enriched log, which
// come after a group separator, are in capitals: SYSCALL="execve" beside
// syscall=59.
func auditFields(s, typ string, into map[string]string) {
	for {
		s = strings.TrimLeft(s, " \x1d,")
		if s == "" {
			return
		}
		end := strings.IndexAny(s, "= \x1d")
		if end < 0 {
			return
		}
		name := s[:end]
		if s[end] != '=' { // a word, as in "avc:  denied  { read }"
			s = s[end:]
			continue
		}
		s = s[end+1:]
		value, quoted := "", false
		switch {
		case strings.HasPrefix(s, `"`):
			value, s, _ = strings.Cut(s[1:], `"`)
			quoted = true
		case strings.HasPrefix(s, "'"):
			// What a program reported, with fields of its own.
			inner, after := s[1:], ""
			if i := strings.IndexByte(inner, 0x1d); i >= 0 {
				inner, after = inner[:i], inner[i:]
			}
			if i := strings.LastIndexByte(inner, '\''); i >= 0 {
				inner = inner[:i]
			}
			if strings.Contains(inner, "=") {
				auditFields(strings.ReplaceAll(inner, "'", " "), typ, into)
			}
			value, quoted, s = inner, true, after
		default:
			if i := strings.IndexAny(s, " \x1d"); i >= 0 {
				value, s = s[:i], s[i:]
			} else {
				value, s = s, ""
			}
			value = strings.TrimSuffix(value, ",")
		}
		if name == "" {
			continue
		}
		if !quoted && (auditText[name] || typ == "EXECVE" && isAuditArg(name)) {
			value = auditUnhex(value)
		}
		if _, dup := into[name]; !dup {
			into[name] = value
		}
	}
}

func isAuditArg(name string) bool {
	return len(name) > 1 && name[0] == 'a' && strings.Trim(name[1:], "0123456789") == ""
}

func auditUnhex(v string) string {
	if len(v) < 2 || len(v)%2 != 0 || strings.Trim(v, "0123456789ABCDEF") != "" {
		return v
	}
	b, err := hex.DecodeString(v)
	if err != nil {
		return v
	}
	// A process title has NUL between arguments, a key \x01 between rules.
	text := strings.TrimRight(string(b), "\x00")
	return strings.ToValidUTF8(strings.NewReplacer("\x00", " ", "\x01", " ").Replace(text), "\uFFFD")
}
