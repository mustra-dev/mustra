package agent

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// stagedForTest is an agent with one staged artifact, made age ago, and a
// server that fails the first failures requests.
func stagedForTest(t *testing.T, age time.Duration, failures int) (*Agent, *evidenceState, *int) {
	t.Helper()
	wait := evidenceWait
	evidenceWait = func(int) time.Duration { return time.Millisecond }
	t.Cleanup(func() { evidenceWait = wait })
	nc, err := gonats.Connect(natsServerForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	requests := 0
	if _, err := nc.Subscribe(bnats.Evidence("a1"), func(m *gonats.Msg) {
		requests++
		var req proto.EvidenceUpload
		_ = json.Unmarshal(m.Data, &req)
		reply := proto.EvidenceUploadReply{OK: true, Offset: req.Offset + int64(len(req.Data))}
		if requests <= failures {
			reply = proto.EvidenceUploadReply{Error: "the evidence volume is full"}
		}
		b, _ := json.Marshal(reply)
		_ = m.Respond(b)
	}); err != nil {
		t.Fatal(err)
	}
	a := &Agent{agentID: "a1", nc: nc, logger: slog.New(slog.DiscardHandler)}
	a.cfg.DataDir = filepath.Join(t.TempDir(), "agent.db")
	if err := os.MkdirAll(a.evidenceDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	st := &evidenceState{Job: proto.EvidenceJob{ID: "ev-12345678"}, Staged: true, Size: 4}
	_, artifact := a.evidencePaths(st.Job.ID)
	if err := os.WriteFile(artifact, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	made := time.Now().Add(-age)
	if err := os.Chtimes(artifact, made, made); err != nil {
		t.Fatal(err)
	}
	return a, st, &requests
}

// A server that takes no evidence for hours gets it when it does again: it
// may not be possible to collect the same a second time.
func TestEvidenceOutlastsALongOutage(t *testing.T) {
	a, st, _ := stagedForTest(t, time.Hour, 3*evidenceAttempts)
	if err := a.uploadEvidence(t.Context(), st); err != nil {
		t.Errorf("the evidence was given up: %v", err)
	}
}

func TestOldEvidenceIsGivenUpAfterSomeAttempts(t *testing.T) {
	a, st, requests := stagedForTest(t, evidenceKeep+time.Hour, 1<<30)
	err := a.uploadEvidence(t.Context(), st)
	if err == nil || errors.Is(err, errEvidenceAbort) {
		t.Errorf("got %v, want the server's last answer", err)
	}
	if *requests != evidenceAttempts {
		t.Errorf("%d attempts, want %d", *requests, evidenceAttempts)
	}
}

// While one upload waits for its next attempt, other evidence is collected.
func TestWaitingUploadDoesNotHoldUpCollection(t *testing.T) {
	a, st, _ := stagedForTest(t, time.Hour, 1<<30)
	waiting := make(chan struct{}, 1)
	evidenceWait = func(int) time.Duration {
		select {
		case waiting <- struct{}{}:
		default:
		}
		return time.Hour
	}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		_ = a.uploadEvidence(t.Context(), st)
	}()
	t.Cleanup(func() { <-ended })
	<-waiting
	select {
	case evidenceSlot <- struct{}{}:
		<-evidenceSlot
	case <-time.After(5 * time.Second):
		t.Error("the slot is still taken")
	}
}
