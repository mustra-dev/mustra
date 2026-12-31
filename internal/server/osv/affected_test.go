package osv

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestGetDetailsOfDistributionAdvisories(t *testing.T) {
	records := map[string]string{
		"RLSA-2026:1": `{"id":"RLSA-2026:1","summary":"Important: nodejs:20 security update","upstream":["CVE-2026-1","CVE-2026-2"],"affected":[
			{"package":{"ecosystem":"Rocky Linux:9","name":"nodejs"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1:20.1-1.module+el9+1"}]}]},
			{"package":{"ecosystem":"Rocky Linux:9","name":"nodejs"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1:20.1-1.module+el9+1"}]}]},
			{"package":{"ecosystem":"Rocky Linux:9","name":"nodejs-debuginfo"},"ranges":[{"events":[{"fixed":"1:20.1-1.module+el9+1"}]}]}]}`,
		// Its range has readline's version; bash's is with the binaries.
		"openSUSE-SU-2024:1": `{"id":"openSUSE-SU-2024:1","summary":"bash on GA media","affected":[{"package":{"ecosystem":"openSUSE:Tumbleweed","name":"bash"},
			"ranges":[{"events":[{"introduced":"0"},{"fixed":"7.0-92.1"}]}],"ecosystem_specific":{"binaries":[{"bash":"4.4-92.1","libreadline7":"7.0-92.1"}]}}]}`,
		"GHSA-ws": `{"id":"GHSA-ws","summary":"ws","affected":[
			{"package":{"ecosystem":"npm","name":"ws"},"ranges":[{"type":"GIT","events":[{"introduced":"0"},{"fixed":"22c28763234aa75a7e1b76f5c01c181260d7917f"}]},
				{"type":"SEMVER","events":[{"introduced":"2.1.0"},{"fixed":"5.2.4"}]}]},
			{"package":{"ecosystem":"npm","name":"ws"},"ranges":[{"type":"SEMVER","events":[{"introduced":"8.0.0"},{"fixed":"8.17.1"}]}]}]}`,
		// Shortened: the real ones list two hundred kernels.
		"UBUNTU-CVE-1": `{"id":"UBUNTU-CVE-1","details":"x","affected":[
			{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.8.0-55.57"}]}]},
			{"package":{"ecosystem":"Ubuntu:22.04:LTS","name":"linux-gke"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
			{"package":{"ecosystem":"Ubuntu:Pro:18.04:LTS","name":"linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"4.15.0-236.248"}]}]},
			{"package":{"ecosystem":"Ubuntu:Pro:18.04:LTS","name":"ansible"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.5.1~esm1"}]}]}]}`,
		// Others use the field for things of their own.
		"GHSA-1": `{"id":"GHSA-1","summary":"Important: not a rating","upstream":["CVE-2026-3"],"affected":[{"package":{"ecosystem":"Go","name":"x"},"ecosystem_specific":{"binaries":"no"}}]}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := records[r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	old := baseURL
	baseURL = srv.URL
	defer func() { baseURL = old }()

	rocky, err := GetDetails(context.Background(), "RLSA-2026:1")
	if err != nil {
		t.Fatal(err)
	}
	if rocky.Severity != "high" || rocky.Summary != "nodejs:20 security update" || !slices.Equal(rocky.CVEIDs, []string{"CVE-2026-1", "CVE-2026-2"}) ||
		len(rocky.Affected) != 1 || !slices.Equal(rocky.Affected[0].Modules, []string{"nodejs:20"}) {
		t.Errorf("%+v", rocky)
	}
	suse, err := GetDetails(context.Background(), "openSUSE-SU-2024:1")
	if err != nil || len(suse.Affected) != 1 || suse.Affected[0].Fixed != "4.4-92.1" {
		t.Errorf("%+v %v", suse, err)
	}
	other, err := GetDetails(context.Background(), "GHSA-1")
	if err != nil || other.Severity != "" || len(other.Affected) != 0 || len(other.CVEIDs) != 0 {
		t.Errorf("%+v %v", other, err)
	}
	for id, want := range map[string][]Affected{
		"GHSA-ws":      {{Ecosystem: "npm", Name: "ws", Fixed: "5.2.4"}, {Ecosystem: "npm", Name: "ws", Fixed: "8.17.1"}},
		"UBUNTU-CVE-1": {{Ecosystem: "Ubuntu:24.04:LTS", Name: "linux", Fixed: "6.8.0-55.57"}, {Ecosystem: "Ubuntu:Pro:18.04:LTS", Name: "ansible", Fixed: "2.5.1~esm1"}},
	} {
		if d, err := GetDetails(context.Background(), id); err != nil || !reflect.DeepEqual(d.Affected, want) {
			t.Errorf("%s: %+v %v, want %+v", id, d, err, want)
		}
	}
	if _, err := GetDetails(context.Background(), "CVE-2026-404"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}
