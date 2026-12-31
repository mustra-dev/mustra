package server

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"runtime"
	"sync"

	"github.com/mustra-dev/mustra/internal/store"
)

// sensorFieldRows is sensorRows with only the named fields of each row. A
// rule about an application's name has no use for its publisher, and most of
// the time and memory of reading a fleet goes into such values. Anything but
// an array of objects goes to sensorRows, which decides what it means.
func sensorFieldRows(data []byte, keys map[string]bool) ([]map[string]any, error) {
	d := jsontext.NewDecoder(bytes.NewReader(data))
	if t, err := d.ReadToken(); err != nil || t.Kind() != '[' {
		return sensorRows(data)
	}
	rows := []map[string]any{}
	for d.PeekKind() == '{' {
		row := make(map[string]any, len(keys))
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
			var v any
			if err := jsonv2.UnmarshalDecode(d, &v); err != nil {
				return sensorRows(data)
			}
			row[key] = v
		}
		if _, err := d.ReadToken(); err != nil {
			return sensorRows(data)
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

// eachSnapshot calls decode for every row's data, several at a time, and
// returns the results in the order of rows.
func eachSnapshot[T any](rows []store.AgentSensorRow, decode func(store.AgentSensorRow) T) []T {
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
