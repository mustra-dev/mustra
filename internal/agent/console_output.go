package agent

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// What commands print on Windows is in the console's code page (850 in most
// of Europe, 932 in Japan) unless they are told otherwise, and JSON carries
// UTF-8 only: every other byte reached the console as a replacement
// character. Scripts are therefore asked for UTF-8, and what still arrives in
// the code page is converted.

// decodeOEM reads text in the console's code page. A variable for tests.
var decodeOEM = oemText

// consoleText is a command's output as UTF-8. Lines are read one by one,
// because one script can print both: its own text in UTF-8, and that of a
// program it started in the code page.
func consoleText(out []byte) string {
	if utf8.Valid(out) {
		return string(out)
	}
	var b strings.Builder
	for line := range bytes.Lines(out) {
		if utf8.Valid(line) {
			b.Write(line)
		} else {
			b.WriteString(decodeOEM(line))
		}
	}
	return b.String()
}

// dropPartialRune removes a character cut in half at the end of b, which
// would make its whole line look like something other than UTF-8.
func dropPartialRune(b []byte) []byte {
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				return b[:i]
			}
			break
		}
	}
	return b
}

// decodeUTF16 converts a file that starts with a UTF-16 byte order mark, and
// leaves any other as it is.
func decodeUTF16(raw []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(raw, []byte{0xFF, 0xFE}):
		order = binary.LittleEndian
	case bytes.HasPrefix(raw, []byte{0xFE, 0xFF}):
		order = binary.BigEndian
	default:
		return raw
	}
	units := make([]uint16, 0, len(raw)/2)
	for b := raw[2:]; len(b) >= 2; b = b[2:] {
		units = append(units, order.Uint16(b))
	}
	return []byte(string(utf16.Decode(units)))
}

// psFirstOnly matches PowerShell that has to come before any other
// statement: param with its attributes, using, and named blocks. A type at
// the start of an expression ([Net.ServicePointManager]::X = 1) does not.
var (
	psFirstOnly = regexp.MustCompile(`(?i)^(\[|(param|using|begin|process|end|clean|dynamicparam)\b)`)
	psTypeFirst = regexp.MustCompile(`^\[[\w.\[\]]+\](::|\$)`)
	psSpace     = regexp.MustCompile(`(?s)^(\s+|<#.*?#>|#[^\n]*)+`)
	psRequires  = regexp.MustCompile(`(?i)^\s*#requires\b`)
)

// psWithUTF8 makes PowerShell source print UTF-8. A script that has to start
// with something else is returned unchanged, and consoleText reads its
// output. The statement goes on the first line, so that the line numbers in
// error messages stay those of the operator's script.
func psWithUTF8(source string) string {
	code := psSpace.ReplaceAllString(strings.TrimPrefix(source, "\ufeff"), "")
	if psFirstOnly.MatchString(code) && !psTypeFirst.MatchString(code) {
		return source
	}
	sep := "; "
	if psRequires.MatchString(source) {
		sep = "\n" // only read at the start of a line
	}
	return strings.TrimSpace(psUTF8Output) + sep + source
}

// deployScriptSource is what is written to disk for a package script.
func deployScriptSource(language, source string) string {
	switch language {
	case "powershell":
		// Windows PowerShell reads a file as UTF-8 only with a mark.
		return "\xef\xbb\xbf" + psWithUTF8(source) + "\nif ($null -ne $LASTEXITCODE) { exit $LASTEXITCODE }\n"
	case "batch":
		// As for custom sensors: cmd.exe also reads the script itself in
		// the code page, and in UTF-8 it finds labels only with CRLF.
		return "@chcp 65001 >nul\r\n" + strings.ReplaceAll(strings.ReplaceAll(source, "\r\n", "\n"), "\n", "\r\n")
	}
	return source
}
