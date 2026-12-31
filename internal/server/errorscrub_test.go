package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestInternalErrorsAreLoggedNotReturned(t *testing.T) {
	var logs bytes.Buffer
	s := &Server{logger: slog.New(slog.NewTextHandler(&logs, nil))}
	h := s.scrubInternalErrors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/text":
			http.Error(w, `get agent: ERROR: relation "agents_secret" does not exist (SQLSTATE 42P01)`, http.StatusInternalServerError)
		case "/json":
			writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "open /var/lib/mustra/x: permission denied"})
		case "/dup":
			http.Error(w, `create deploy credential: ERROR: duplicate key value violates unique constraint "deploy_credentials_name_key" (SQLSTATE 23505)`, http.StatusInternalServerError)
		case "/bad":
			http.Error(w, "name is required", http.StatusBadRequest)
		case "/unavailable":
			http.Error(w, "no credential encryption key is configured", http.StatusServiceUnavailable)
		default:
			w.Write([]byte("ok"))
		}
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/text", nil))
	rid := rec.Header().Get("X-Request-Id")
	if rec.Code != 500 || rid == "" {
		t.Fatalf("status %d, request id %q", rec.Code, rid)
	}
	if strings.Contains(rec.Body.String(), "agents_secret") || strings.Contains(rec.Body.String(), "SQLSTATE") {
		t.Fatalf("internal error leaked to the client: %q", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), rid) {
		t.Errorf("the generic message should carry the request id: %q", rec.Body.String())
	}
	if !strings.Contains(logs.String(), "agents_secret") || !strings.Contains(logs.String(), rid) {
		t.Errorf("the original error and request id must be logged: %s", logs.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/json", nil))
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("a JSON 500 must stay JSON: %v %q", err, rec.Body.String())
	}
	if strings.Contains(body["error"], "/var/lib") || body["request_id"] != rec.Header().Get("X-Request-Id") {
		t.Errorf("json 500: %v", body)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/dup", nil))
	if rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), "deploy_credentials_name_key") {
		t.Errorf("a unique violation should be a 409 without the constraint name: %d %q", rec.Code, rec.Body.String())
	}

	for path, want := range map[string]string{"/bad": "name is required", "/unavailable": "no credential encryption key", "/ok": "ok"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s: %d %q should pass through", path, rec.Code, rec.Body.String())
		}
	}
}

func TestScrubWriterKeepsStreaming(t *testing.T) {
	s := &Server{}
	h := s.scrubInternalErrors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("SSE handlers need a Flusher")
		}
		w.Write([]byte("data: 1\n\n"))
		f.Flush()
		if err := http.NewResponseController(w).SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
			t.Errorf("ResponseController: %v", err)
		}
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/events", nil))
	if !rec.Flushed || rec.Body.String() != "data: 1\n\n" {
		t.Errorf("flushed=%v body=%q", rec.Flushed, rec.Body.String())
	}
}

// Postgres refusing a NUL byte or invalid UTF-8 is the caller's malformed
// input: a 400 without the driver text, not a 500.
func TestUnstorableCharactersAreBadRequests(t *testing.T) {
	s := &Server{}
	h := s.scrubInternalErrors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `get sensor data: ERROR: invalid byte sequence for encoding "UTF8": 0x00 (SQLSTATE 22021)`, http.StatusInternalServerError)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/agents/x/sensor/facts", nil))
	if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), "SQLSTATE") {
		t.Fatalf("got %d %q, want a 400 without the driver message", rec.Code, rec.Body.String())
	}
}

// A value the database has no room for is the caller's mistake too.
func TestValuesOutOfRangeAreBadRequests(t *testing.T) {
	for detail, want := range map[string]int{
		`upsert software package: failed to encode args[18]: unable to encode 9223372036854775807 into binary format for int4 (OID 23): 9223372036854775807 is greater than maximum value for int4`: http.StatusBadRequest,
		`ERROR: invalid input syntax for type timestamp with time zone: "abc" (SQLSTATE 22007)`:                                                                                                     http.StatusBadRequest,
		`ERROR: date/time field value out of range: "0" (SQLSTATE 22008)`:                                                                                                                           http.StatusBadRequest,
		`upsert computer group: ERROR: index row size 3456 exceeds btree version 4 maximum 2704 for index "computer_groups_name_key" (SQLSTATE 54000)`:                                              http.StatusBadRequest,
		`failed to encode args[0]: unable to encode struct {}{} into text format for text (OID 25): cannot find encode plan`:                                                                        http.StatusInternalServerError,
	} {
		h := (&Server{}).scrubInternalErrors(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, detail, http.StatusInternalServerError)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/x", nil))
		if rec.Code != want || strings.Contains(rec.Body.String(), "index") || strings.Contains(rec.Body.String(), "int4") {
			t.Errorf("%s: %d %s", detail, rec.Code, rec.Body)
		}
	}
}

// Postgres repeats the refused value before saying what is wrong with it,
// so a long value must not hide the reason.
func TestLongRefusedValuesAreBadRequests(t *testing.T) {
	for _, pieces := range []int{1, 7} {
		var logs bytes.Buffer
		h := (&Server{logger: slog.New(slog.NewTextHandler(&logs, nil))}).scrubInternalErrors(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			detail := `list audit events: ERROR: invalid input syntax for type timestamp with time zone: "` + strings.Repeat("x", 100<<10) + `" (SQLSTATE 22007)`
			for i := 0; i < pieces; i++ {
				_, _ = w.Write([]byte(detail[len(detail)*i/pieces : len(detail)*(i+1)/pieces]))
			}
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/audit", nil))
		if rec.Code != http.StatusBadRequest || strings.Contains(logs.String(), "level=ERROR") {
			t.Errorf("%d pieces: %d %s", pieces, rec.Code, rec.Body)
		}
		if logs.Len() > maxLoggedErrorBody+1024 {
			t.Errorf("logged %d bytes", logs.Len())
		}
	}
}
