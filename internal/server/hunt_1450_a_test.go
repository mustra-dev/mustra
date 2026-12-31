package server

import (
	"context"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// What a finished scan reports leaves out the checks under an exception, as
// the page and the score do.
func TestScanCompletionLeavesOutExceptedChecks(t *testing.T) {
	f, policy, _ := complianceFixture(t)
	p := policy("Rules " + f.host)
	e, err := f.st.CreateComplianceException(f.ctx, store.ComplianceException{ID: idgen.New("exc-"), Title: "Accepted", PolicyID: p.ID, Reason: "kiosk"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.st.DeleteComplianceException(context.Background(), e.ID) })
	f.s.agentRequest = func(context.Context, string, []byte) ([]byte, error) {
		return []byte(`{"ok":true,"results":[{"id":"1","state":"fail"},{"id":"2","state":"fail"}]}`), nil
	}
	f.s.runCompliance(f.ctx, p, []proto.ComplianceCheck{{ID: "1", Title: "Accepted"}, {ID: "2", Title: "Open"}},
		[]store.AgentRecord{{AgentID: f.agent, Hostname: f.host}})
	for {
		select {
		case ev := <-f.s.integrations().queue:
			if ev.Type != "completed" {
				continue
			}
			if got := ev.Detail["failing_checks"]; got != 1 {
				t.Errorf("failing_checks = %v, want 1 (%s)", got, ev.Body)
			}
			return
		default:
			t.Fatal("nothing was reported")
		}
	}
}
