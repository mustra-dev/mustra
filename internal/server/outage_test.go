package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// A message is given up on for what is wrong with it, not because Postgres
// was away for all of its tries.
func TestAnOutageOfTheDatabaseDropsNoMessage(t *testing.T) {
	s := &Server{logger: slog.New(slog.DiscardHandler)}
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"restarting":        {&pgconn.PgError{Code: "57P01"}, "nak-delay 1"},
		"starting up":       {&pgconn.PgError{Code: "57P03"}, "nak-delay 1"},
		"no connections":    {&pgconn.PgError{Code: "53300"}, "nak-delay 1"},
		"disk full":         {&pgconn.PgError{Code: "53100"}, "nak-delay 1"},
		"connection broke":  {io.ErrUnexpectedEOF, "nak-delay 1"},
		"refused":           {&net.OpError{Op: "dial", Err: errors.New("connection refused")}, "nak-delay 1"},
		"server stopping":   {context.Canceled, "nak-delay 1"},
		"refused the value": {&pgconn.PgError{Code: "22P05"}, "term 1"},
		"breaks a rule":     {&pgconn.PgError{Code: "23503"}, "term 1"},
		"statement stuck":   {context.DeadlineExceeded, "term 1"},
		"bad file name":     {&os.PathError{Op: "open", Path: "x", Err: syscall.ENAMETOOLONG}, "term 1"},
		"not ours":          {errors.New("deployment event does not match a persisted target"), "term 1"},
	} {
		log := &brokerLog{}
		s.retryOrTerm(&fakeMsg{log: log, seq: 1, delivered: maxRedeliveries}, "test", fmt.Errorf("record: %w", c.err))
		if got := log.list(); !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: %v, want %s", name, got, c.want)
		}
	}
	// The real thing: nobody listens there.
	_, err := pgconn.Connect(t.Context(), "postgres://u:p@127.0.0.1:1/x?sslmode=disable&connect_timeout=2")
	if !databaseAway(fmt.Errorf("finish agent action: %w", err)) {
		t.Errorf("a refused connection is not an outage: %v", err)
	}
}

// The same for snapshots, which the pool holds and tries again itself.
func TestIngestKeepsSnapshotsThroughAnOutage(t *testing.T) {
	tries := 0
	p, log := testIngestPool(t, 1, func(context.Context, *ingestItem) error {
		if tries++; tries <= 3*maxRedeliveries {
			return fmt.Errorf("record: %w", &pgconn.PgError{Code: "57P03"})
		}
		return nil
	})
	p.delay = time.Millisecond
	p.submit("a", &fakeMsg{log: log, seq: 1, delivered: 1})
	eventually(t, "an answer", func() bool { return len(log.list()) == 1 })
	if got := log.list(); got[0] != "ack 1" {
		t.Errorf("answered %v, want it stored", got)
	}
}
