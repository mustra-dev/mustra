package osv

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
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
	if _, err := GetDetails(context.Background(), "CVE-2026-404"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}
