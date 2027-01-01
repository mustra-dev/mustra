package server

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

func TestDeploymentLogRefusesATimeItCannotRead(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	t.Setenv("MUSTRA_PACKAGE_FILE_DIR", t.TempDir())
	job := idgen.New("act-")
	pkg, rev := f.publishedPackage()
	if err := f.st.CreateDeployJob(context.Background(), proto.DeployJob{ID: job, AgentID: f.ids[0], PackageID: pkg, RevisionID: rev}); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]int{"": 200, "?before=2026-10-31T12:00:00%2B02:00": 200, "?before=2026-10-31T12:00:00+02:00": 400, "?before=yesterday": 400} {
		req := httptest.NewRequest("GET", "/api/deploy/jobs/x/logs"+query, nil)
		req.SetPathValue("job", job)
		rec := httptest.NewRecorder()
		f.server().handleDeployLogs(rec, req)
		if rec.Code != want {
			t.Errorf("%q: %d %s", query, rec.Code, rec.Body)
		}
	}
}
