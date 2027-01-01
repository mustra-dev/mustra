package server

import (
	"compress/gzip"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// compressedRoutes are the lists that hold the whole fleet and reach tens of
// megabytes at a few thousand endpoints. They are named one by one, not
// chosen by size: compressing an answer that holds both a secret and text
// from the request lets somebody who sees only its length guess the secret
// (BREACH). None of these holds a credential or repeats the request. Event
// streams and downloads stay out because they are flushed or already packed.
var compressedRoutes = map[string]bool{
	"GET /api/agents":             true,
	"GET /api/clients/health":     true,
	"GET /api/clients/status":     true,
	"GET /api/compliance/results": true,
	"GET /api/enforce/results":    true,
	"GET /api/integrity":          true,
	"GET /api/patches":            true,
	"GET /api/risk":               true,
	"GET /api/risk/remediation":   true,
	"GET /api/software-inventory": true,
	"GET /api/threats":            true,
}

// compressMin is the smallest answer worth the work.
const compressMin = 16 << 10

// Fastest level: JSON of this kind shrinks about tenfold at any of them, and
// this one keeps up with a gigabit link.
var gzipWriters = sync.Pool{New: func() any {
	z, _ := gzip.NewWriterLevel(nil, gzip.BestSpeed)
	return z
}}

func compressJSON(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Accept-Encoding")
		if r.Method != http.MethodGet || !acceptsGzip(r.Header.Values("Accept-Encoding")) {
			next.ServeHTTP(w, r)
			return
		}
		cw := &compressWriter{ResponseWriter: w}
		defer cw.close()
		next.ServeHTTP(cw, r)
	})
}

// acceptsGzip reads Accept-Encoding, where "gzip;q=0" means never.
func acceptsGzip(headers []string) bool {
	for _, part := range strings.Split(strings.Join(headers, ","), ",") {
		name, params, _ := strings.Cut(part, ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		q, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(params)), "q=")
		if !ok {
			return true
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(q), 64)
		return err == nil && v > 0
	}
	return false
}

// compressWriter decides at the first write, which for these handlers is the
// whole answer: only a successful JSON answer over compressMin that nothing
// else has encoded is compressed. A handler that sends no body, or an error,
// is passed through.
type compressWriter struct {
	http.ResponseWriter
	status  int
	decided bool
	z       *gzip.Writer
}

func (w *compressWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}

func (w *compressWriter) Write(b []byte) (int, error) {
	if !w.decided {
		h := w.Header()
		ok := (w.status == 0 || w.status == http.StatusOK) && len(b) >= compressMin &&
			strings.HasPrefix(h.Get("Content-Type"), "application/json") && h.Get("Content-Encoding") == ""
		if ok {
			h.Set("Content-Encoding", "gzip")
			h.Del("Content-Length")
		}
		w.sendHeader()
		if ok {
			w.z = gzipWriters.Get().(*gzip.Writer)
			w.z.Reset(w.ResponseWriter)
		}
	}
	if w.z != nil {
		return w.z.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

func (w *compressWriter) sendHeader() {
	w.decided = true
	if w.status != 0 {
		w.ResponseWriter.WriteHeader(w.status)
	}
}

func (w *compressWriter) close() {
	if !w.decided {
		w.sendHeader()
	}
	if w.z != nil {
		_ = w.z.Close()
		w.z.Reset(nil)
		gzipWriters.Put(w.z)
	}
}

// Unwrap lets http.ResponseController reach the connection's deadlines.
func (w *compressWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
