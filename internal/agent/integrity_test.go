package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The server records a file missing from a list as removed, so a list cut
// short by the time limit must not be sent as if it were complete.
func TestCollectionCutShortIsNotAList(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if files, err := collectIntegrity(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("integrity: %d files, %v", len(files), err)
	}
	if certs, err := collectCertificates(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("certificates: %d, %v", len(certs), err)
	}
	// Hashing thousands of files, or asking every listening port, takes longer
	// than most sensors get.
	for _, kind := range []proto.SensorKind{proto.SensorIntegrity, proto.SensorCertificates} {
		if got := sensorTimeout(kind); got < 2*time.Minute {
			t.Errorf("%s gets only %s", kind, got)
		}
	}
}
