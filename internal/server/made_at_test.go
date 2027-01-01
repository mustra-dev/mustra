package server

import (
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestMadeAt(t *testing.T) {
	arrived := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	h := time.Hour
	for name, c := range map[string]struct{ written, sent, want time.Time }{
		"older agent":                       {arrived.Add(-h), time.Time{}, arrived.Add(-h)},
		"older agent, clock ahead":          {arrived.Add(h), time.Time{}, arrived},
		"sent at once":                      {arrived, arrived, arrived},
		"clock slow":                        {arrived.Add(-9 * h), arrived.Add(-9 * h), arrived},
		"clock ahead":                       {arrived.Add(9 * h), arrived.Add(9 * h), arrived},
		"waited, clock ahead":               {arrived.Add(7 * h), arrived.Add(9 * h), arrived.Add(-2 * h)},
		"clock set back while it waited":    {arrived.Add(9 * h), arrived, arrived},
		"no time in the message":            {time.Time{}, arrived, time.Time{}},
		"clock at its epoch, then set":      {time.Unix(0, 0), arrived, time.Unix(0, 0)},
		"an absurd time does not lie ahead": {time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), arrived, arrived},
	} {
		if got := madeAt(c.written, c.sent, arrived); !got.Equal(c.want) {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	if got := madeAt(arrived, arrived, time.Time{}); !got.Equal(arrived) {
		t.Errorf("without an arrival time: %s", got)
	}
}

type headerMsg struct {
	fakeMsg
	header nats.Header
}

func (m *headerMsg) Headers() nats.Header { return m.header }

func TestSentAtOfAMessage(t *testing.T) {
	at := time.Date(2026, 5, 1, 12, 0, 0, 5, time.UTC)
	for v, want := range map[string]time.Time{at.Format(time.RFC3339Nano): at, "": {}, "yesterday": {}} {
		if got := sentAt(&headerMsg{header: nats.Header{proto.SentAtHeader: {v}}}); !got.Equal(want) {
			t.Errorf("%q: %s", v, got)
		}
	}
	if got := sentAt(&fakeMsg{}); !got.IsZero() { // an older agent's
		t.Errorf("without a header: %s", got)
	}
}
