package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// A versioned package says itself how to tell that it is installed. The
// window must ask that, not look for an app named like the package.
func TestSelfServiceKnowsAVersionedPackageIsInstalled(t *testing.T) {
	f := newMCPFixture(t)
	app := "org.example." + strings.ToLower(idgen.New("t"))
	pkgID := idgen.New("sw-")
	if _, err := f.st.UpsertSoftwarePackage(f.ctx, store.SoftwarePackage{ID: pkgID, Kind: store.KindSoftware, Name: "Example Tool " + pkgID,
		Enabled: true, SelfService: true, Commands: map[string]store.SoftwareOps{}, Source: "manual", CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteSoftwarePackage(context.Background(), pkgID) })
	rev, err := f.st.SaveDeployDraft(f.ctx, proto.DeployRevision{ID: idgen.New("rev-"), PackageID: pkgID, Label: "2.0", CreatedBy: "test",
		Definition: proto.DeployDefinition{Version: 1, Variants: []proto.DeployVariant{{ID: "linux", OS: "linux", Version: "2.0",
			Detection: &proto.DeployCheck{Kind: "app", Name: app, Field: "version", Operator: "gte", Value: "2.0"},
			Actions: map[string]proto.DeployAction{"install": {Steps: []proto.DeployStep{{ID: "s1", Name: "install",
				Script: &proto.DeployScript{Language: "shell", Source: "true", TimeoutSeconds: 60}}}}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.PublishDeployRevision(f.ctx, *rev); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		has  proto.InstalledApp
		want bool
	}{
		{proto.InstalledApp{Name: app, Version: "2.1"}, true},
		{proto.InstalledApp{Name: app, Version: "1.4"}, false}, // the version the package replaces
		{proto.InstalledApp{Name: "something else", Version: "2.1"}, false},
	} {
		f.installed(f.agent, c.has)
		found := false
		for _, it := range f.s.selfServiceState(f.ctx, f.agent).Items {
			if it.ID == pkgID {
				found = true
				if it.Installed != c.want {
					t.Errorf("with %s %s the window says installed=%v", c.has.Name, c.has.Version, it.Installed)
				}
			}
		}
		if !found {
			t.Fatal("the package is not offered")
		}
	}
}

// Endpoints do not show a survey whose deadline has passed, so sending one
// only makes a notice that leads nowhere.
func TestExpiredSurveyIsNotSent(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	for _, c := range []struct {
		deadline *time.Time
		code     int
	}{{&past, 409}, {&future, 200}, {nil, 200}} {
		sv, err := f.st.UpsertSurvey(context.Background(), store.Survey{ID: idgen.New("srv-"), Name: "n", Title: "How was it?", DeadlineAt: c.deadline, CreatedBy: "test",
			Questions: []proto.SurveyQuestion{{ID: "q1", Kind: "text", Text: "Well?"}}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteSurvey(context.Background(), sv.ID) })
		rec := serveGated(s, "POST /api/surveys/{id}/send", "POST", "/", `{"agent_ids":["`+f.ids[0]+`"]}`,
			&store.User{ID: "usr-root", Username: "root", Active: true, IsAdmin: true}, map[string]string{"id": sv.ID})
		if rec.Code != c.code {
			t.Errorf("deadline %v: %d %s", c.deadline, rec.Code, rec.Body)
		}
	}
}
