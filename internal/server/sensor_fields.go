package server

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"runtime"
	"sync"

	"github.com/mustra-dev/mustra/internal/proto"
)

// sharedRows holds the rows sensorFieldRows made, by what they say.
type sharedRows struct {
	mu   sync.RWMutex
	rows map[string]map[string]any
	// certs are the certificates reportedCerts made, the same way.
	certs map[string]*reportedCert
}

// maxSharedRows is when it starts over: processes, unlike applications, are
// different on every endpoint, and versions nobody runs any more pile up.
const maxSharedRows = 100_000

func (s *sharedRows) get(said []byte) map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rows[string(said)]
}

func (s *sharedRows) add(said []byte, row map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rows == nil || len(s.rows) >= maxSharedRows {
		s.rows = map[string]map[string]any{}
	}
	s.rows[string(said)] = row
}

func (s *sharedRows) cert(said []byte) *reportedCert {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.certs[string(said)]
}

// addCert returns the certificate to use: another endpoint, read at the same
// time, may have added the same one first.
func (s *sharedRows) addCert(said []byte, c *reportedCert) *reportedCert {
	s.mu.Lock()
	defer s.mu.Unlock()
	if have := s.certs[string(said)]; have != nil {
		return have
	}
	if s.certs == nil || len(s.certs) >= maxSharedRows {
		s.certs = map[string]*reportedCert{}
	}
	s.certs[string(said)] = c
	return c
}

// sensorFieldRows is sensorRows with only the named fields of each row. A
// rule about an application's name has no use for its publisher, and most of
// the time and memory of reading a fleet goes into such values. Anything but
// an array of objects goes to sensorRows, which decides what it means.
//
// Rows that say the same are one map wherever they appear, so nobody may
// change one: 5,000 endpoints have the same few thousand applications, and
// a map for each of their million rows costs more than reading them.
func sensorFieldRows(data []byte, keys map[string]bool, shared *sharedRows) ([]map[string]any, error) {
	var said []byte // the row's wanted fields as sent
	d := jsontext.NewDecoder(bytes.NewReader(data))
	if t, err := d.ReadToken(); err != nil || t.Kind() != '[' {
		return sensorRows(data)
	}
	rows := []map[string]any{}
	for d.PeekKind() == '{' {
		said = said[:0]
		if _, err := d.ReadToken(); err != nil {
			return sensorRows(data)
		}
		for d.PeekKind() == '"' {
			t, err := d.ReadToken()
			if err != nil {
				return sensorRows(data)
			}
			key := t.String()
			if !keys[key] {
				if err := d.SkipValue(); err != nil {
					return sensorRows(data)
				}
				continue
			}
			v, err := d.ReadValue()
			if err != nil {
				return sensorRows(data)
			}
			said = append(append(append(append(said, key...), 0), v...), 0)
		}
		if _, err := d.ReadToken(); err != nil {
			return sensorRows(data)
		}
		row := shared.get(said)
		if row == nil {
			row = make(map[string]any, len(keys))
			for rest := said; len(rest) > 0; {
				key, after, _ := bytes.Cut(rest, []byte{0})
				raw, after, _ := bytes.Cut(after, []byte{0})
				var v any
				if err := jsonv2.Unmarshal(raw, &v); err != nil {
					return sensorRows(data)
				}
				row[string(key)] = v
				rest = after
			}
			shared.add(said, row)
		}
		rows = append(rows, row)
	}
	if t, err := d.ReadToken(); err != nil || t.Kind() != ']' {
		return sensorRows(data)
	}
	if _, err := d.ReadToken(); err != io.EOF {
		return sensorRows(data)
	}
	return rows, nil
}

// decodeWorkers bounds how much of the server one view may keep busy.
func decodeWorkers() int { return max(1, min(4, runtime.GOMAXPROCS(0)-1)) }

// eachSnapshot calls decode for every row, several at a time, and returns
// the results in the order of rows.
func eachSnapshot[S, T any](rows []S, decode func(S) T) []T {
	out := make([]T, len(rows))
	next := make(chan int)
	var wg sync.WaitGroup
	for range decodeWorkers() {
		wg.Go(func() {
			for i := range next {
				out[i] = decode(rows[i])
			}
		})
	}
	for i := range rows {
		next <- i
	}
	close(next)
	wg.Wait()
	return out
}

// appFields are the fields of an installed application kept in memory for
// the whole fleet. Every other one is read when somebody asks for it.
var appFields = map[string]bool{"name": true, "version": true, "publisher": true, "vendor": true}

// installedApps is every endpoint's installed applications, with appFields
// of each. It is the largest sensor by far and the one most views and rules
// look at, so the decoded rows are kept, shared between endpoints, and only
// the snapshots replaced since the last call are read again.
func (s *Server) installedApps(ctx context.Context) ([]fleetRow[[]map[string]any], error) {
	return s.appSnapshots.listDecoded(ctx, s.store, s.logger, proto.SensorInstalledApps, func(data []byte, shared *sharedRows) ([]map[string]any, error) {
		return sensorFieldRows(data, appFields, shared)
	})
}
