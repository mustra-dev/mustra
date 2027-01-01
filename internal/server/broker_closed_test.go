package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"
)

// Without its broker connection the server only looks alive, so it ends with
// an error, on which it is started again. One that was asked to stop does not.
func TestAClosedBrokerConnectionEndsTheServer(t *testing.T) {
	why := errors.New("nats: something new")
	for name, c := range map[string]struct {
		lost error
		stop bool
		want error
	}{
		"closed with a reason":    {lost: why, want: why},
		"closed without a reason": {want: gonats.ErrConnectionClosed},
		"asked to stop":           {stop: true},
	} {
		t.Run(name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			s := &Server{logger: slog.New(slog.DiscardHandler), httpSrv: &http.Server{ReadHeaderTimeout: time.Second}}
			served := make(chan error, 1)
			go func() { served <- s.httpSrv.Serve(l) }()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			lost := make(chan error, 2)
			if c.stop {
				cancel()
			} else {
				lost <- c.lost
			}
			if err := s.serveUntil(ctx, lost, nil, nil); !errors.Is(err, c.want) {
				t.Errorf("ended with %v, want %v", err, c.want)
			}
			select {
			case <-served:
			case <-time.After(5 * time.Second):
				t.Error("the console is still being served")
			}
		})
	}
}
