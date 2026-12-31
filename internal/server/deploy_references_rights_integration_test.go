package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Moving references to another version changed schedules and playbooks that
// reach endpoints outside the caller's management rights.
func TestReferencesOutsideRightsAreNotChanged(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	pkg, from := f.publishedPackage()
	old, err := f.st.GetDeployRevision(ctx, from)
	if err != nil {
		t.Fatal(err)
	}
	next, err := f.st.SaveDeployDraft(ctx, proto.DeployRevision{ID: idgen.New("rev-"), PackageID: pkg, Label: "2", CreatedBy: "test", Definition: old.Definition})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.PublishDeployRevision(ctx, *next); err != nil {
		t.Fatal(err)
	}
	in, out := staticGroup(t, f.st, "mine", f.ids[0]), staticGroup(t, f.st, "theirs", f.ids[1])
	limited, _ := f.person([]string{in}, auth.PermDeployManage, auth.PermFleetRead)
	unset := f.contentPerson()
	steps := `[{"id":"s1","kind":"package","operation":"install","package_id":"` + pkg + `","revision_id":"` + from + `"}]`
	inside, outside := f.playbookBy(f.author.Username, in, steps), f.playbookBy(f.author.Username, out, steps)
	move := func(who *store.User, pb store.Playbook) (int, string) {
		refs, err := f.st.DeployReferences(ctx, from)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range refs {
			if r.ID != pb.ID {
				continue
			}
			body, _ := json.Marshal(map[string]any{"replacement": next.ID, "references": map[string]string{r.Key: r.Fingerprint}})
			rec := serveGated(s, "POST /api/deploy/revisions/{revision}/references", "POST", "/", string(body), who, map[string]string{"revision": from})
			return rec.Code, rec.Body.String()
		}
		t.Fatal("no reference")
		return 0, ""
	}
	if code, body := move(limited, outside); code != http.StatusForbidden {
		t.Errorf("outside their rights: %d %s", code, body)
	}
	if code, body := move(unset, inside); code != http.StatusForbidden {
		t.Errorf("outside their content sets: %d %s", code, body)
	}
	if code, body := move(limited, inside); code != http.StatusOK {
		t.Errorf("inside their rights: %d %s", code, body)
	}
}
