package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// The expiry says how long a deployment waits to start. One that is at work
// still needs the files of its later steps.
func TestRunningDeploymentDownloadsPastItsExpiry(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	dir := t.TempDir()
	t.Setenv("MUSTRA_PACKAGE_FILE_DIR", dir)
	s := f.server()
	for _, tc := range []struct {
		status  string
		expires time.Duration
		want    int
	}{
		{"running", -time.Hour, 200},
		{"waiting", -time.Hour, 200},
		{"queued", time.Hour, 200},
		{"queued", -time.Hour, 403},
		{"held", -time.Hour, 403},
		{"accepted", -time.Hour, 403},
		{"succeeded", time.Hour, 403},
		{"cancelled", time.Hour, 403},
	} {
		id, path := idgen.New("pf-"), ""
		j := f.queueJob(f.ids[0], tc.status, 2*time.Hour, func(j *proto.DeployJob) {
			path = "/deploy-files/" + j.ID + "/" + id
			j.ExpiresAt = time.Now().Add(tc.expires)
			j.Packages = []proto.DeployPackagePlan{{PackageID: "p", Files: map[string]proto.PackageFileRef{id: {Name: "a", URL: "https://mustra.example" + path + "?t=tok"}}}}
		})
		if _, err := f.st.CreatePackageFile(t.Context(), store.PackageFile{ID: id, PackageID: j.PackageID, Name: "a", SizeBytes: 1, SHA256: "00"}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, id), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		get := func(token string) int {
			r := httptest.NewRequest(http.MethodGet, path+"?t="+token, nil)
			r.SetPathValue("job", j.ID)
			r.SetPathValue("file", id)
			w := httptest.NewRecorder()
			s.handleDeployFile(w, r)
			return w.Code
		}
		if got := get("tok"); got != tc.want {
			t.Errorf("%s, expiry in %s: %d, want %d", tc.status, tc.expires, got, tc.want)
		}
		if got := get("wrong"); got != 403 {
			t.Errorf("%s with a wrong token: %d", tc.status, got)
		}
	}
}
