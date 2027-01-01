package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// "Update eligible" is any other version than the target. Nothing said that
// for a newer one the update is a step back.
func TestNewerThanTargetIsPointedOut(t *testing.T) {
	for _, c := range []struct {
		found, target string
		want          bool
	}{
		{"2.10.0", "2.9.1", true},
		{"2.9.0", "2.10.1", false},
		{"2.9.1", "2.9.1", false},
		{"2.9.1-3ubuntu1", "2.9.1", false}, // the distribution's own revision of it
		{"1.2.0.0", "1.2", false},
		{"installed", "2.9.1", false}, // found, without a version
		{"2024a", "v3", false},
		{"", "1.0", false},
	} {
		if got := newerThanTarget(c.found, c.target); got != c.want {
			t.Errorf("newerThanTarget(%q, %q) = %v, want %v", c.found, c.target, got, c.want)
		}
	}
}

func TestApplicabilitySaysAnUpdateMayDowngrade(t *testing.T) {
	f := newLeftOutFixture(t)
	ctx := context.Background()
	id := f.agent
	putSnapshot(t, f.st, id, "installed_apps", time.Now(), []map[string]any{{"name": "Example Tool 1600", "version": "3.1"}})
	pkg := store.SoftwarePackage{ID: idgen.New("sw-"), Name: "Example Tool 1600", Version: "3.0", Enabled: true,
		Commands: map[string]store.SoftwareOps{"linux": {Install: "true", Update: "true"}}}
	for version, newer := range map[string]bool{"3.0": true, "3.2": false} {
		pkg.Version = version
		rows, _, err := f.s.applicability(ctx, pkg)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.AgentID != id {
				continue
			}
			if r.State != stateUpdateEligible || r.NewerThanTarget != newer || strings.Contains(r.Reason, "downgrade") != newer {
				t.Errorf("target %s: %+v", version, r)
			}
		}
	}
}

func TestDrawerWarnsAboutDowngrades(t *testing.T) {
	runPageScript(t, staticPart(t, "software.html", "const downgradeText", "// hiddenText says why")+
		`done([downgradeText(0), downgradeText(1), downgradeText(3)]);`,
		`["", "1 of them has a newer version than the target: an update may downgrade it.", "3 of them have a newer version than the target: an update may downgrade them."]`)
}
