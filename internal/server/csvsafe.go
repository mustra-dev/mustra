package server

import (
	"encoding/csv"
	"io"
	"regexp"
)

// CSV exports are opened in spreadsheets, and a spreadsheet treats a cell
// beginning with = + - @ (or a tab or carriage return before one) as a
// formula. Agent-reported values — hostnames, software names, log levels —
// end up in these cells, so an endpoint could otherwise plant
// =HYPERLINK(...) or a DDE payload in an operator's export. Such cells are
// prefixed with a single quote, which spreadsheets show as text.

// negativeNumber is a value that begins like a formula and is none.
var negativeNumber = regexp.MustCompile(`\A-[0-9]+(\.[0-9]+)?\z`)

type safeCSVWriter struct{ *csv.Writer }

func newSafeCSVWriter(w io.Writer) *safeCSVWriter { return &safeCSVWriter{csv.NewWriter(w)} }

func (w *safeCSVWriter) Write(rec []string) error {
	out := make([]string, len(rec))
	for i, c := range rec {
		out[i] = csvCell(c)
	}
	return w.Writer.Write(out)
}

func csvCell(c string) string {
	if c == "" {
		return c
	}
	if negativeNumber.MatchString(c) {
		return c // a quote would make text of it, which nothing can add up
	}
	switch c[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + c
	}
	return c
}
