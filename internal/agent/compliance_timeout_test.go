package agent

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Half of a command's output is not an answer: neither a failure, which
// Enforce would remediate, nor a pass for a rule that looks for an absence.
func TestCheckCommandCutShortIsUnknown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sh commands")
	}
	old := complianceCommandTimeout
	complianceCommandTimeout = 300 * time.Millisecond
	defer func() { complianceCommandTimeout = old }()
	for _, rule := range []string{
		"c:echo first; sleep 5; echo wanted -> r:wanted",
		"not c:echo first; sleep 5; echo bad -> r:bad",
		"c:echo first; sleep 5",
		"u:echo first; sleep 5; echo wanted -> r:wanted",
	} {
		res := evaluateCheck(context.Background(), proto.ComplianceCheck{ID: "x", Rules: []string{rule}, Condition: "all"})
		if res.State != "unknown" || res.Detail != checkCutShort {
			t.Errorf("%s: %s (%s)", rule, res.State, res.Detail)
		}
	}
	// A failing command has answered, and so has one that leaves a program
	// running behind it, without holding up the check until that ends.
	complianceCommandTimeout = old
	oldDelay := softwareWaitDelay
	softwareWaitDelay = 200 * time.Millisecond
	defer func() { softwareWaitDelay = oldDelay }()
	start := time.Now()
	for _, rule := range []string{"c:echo wanted; exit 3 -> r:wanted", "c:sleep 15 & echo wanted -> r:wanted"} {
		if res := evaluateCheck(context.Background(), proto.ComplianceCheck{ID: "x", Rules: []string{rule}, Condition: "all"}); res.State != "pass" && res.State != "passed" {
			t.Errorf("%s: %s (%s)", rule, res.State, res.Detail)
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}
