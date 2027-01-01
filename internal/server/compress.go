package server

import (
	"bytes"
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
		if r.Method == http.MethodGet && acceptsGzip(r.Header.Values("Accept-Encoding")) {
			w = &gzipReply{ResponseWriter: w}
		}
		next.ServeHTTP(w, r)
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

// gzipReply marks a request whose JSON answer writeJSONResponse may compress.
// Whatever else a handler writes, such as an error, passes through as it is.
type gzipReply struct {
	http.ResponseWriter
	begun bool // the headers are sent, so it is too late to say "gzip"
}

func (w *gzipReply) WriteHeader(code int) {
	w.begun = true
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the connection's deadlines.
func (w *gzipReply) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// compressed is body as it should be sent to w, which is told when that is
// compressed.
func compressed(w http.ResponseWriter, body []byte) []byte {
	g, ok := w.(*gzipReply)
	if !ok || g.begun || len(body) < compressMin || w.Header().Get("Content-Encoding") != "" {
		return body
	}
	var out bytes.Buffer
	z := gzipWriters.Get().(*gzip.Writer)
	defer gzipWriters.Put(z)
	z.Reset(&out)
	if _, err := z.Write(body); err != nil {
		return body
	}
	if err := z.Close(); err != nil {
		return body
	}
	w.Header().Set("Content-Encoding", "gzip")
	return out.Bytes()
}
