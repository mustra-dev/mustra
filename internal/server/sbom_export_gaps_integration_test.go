package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

func TestSBOMExportSaysWhatIsMissing(t *testing.T) {
	h := newTriageHarness(t)
	cut, never, retired := h.agent("cut-"+h.tag, ""), h.agent("never-"+h.tag, ""), h.agent("retired-"+h.tag, "")
	for _, id := range []string{cut, retired} {
		if err := h.st.ReplaceAgentSBOM(h.ctx, store.SBOMScan{AgentID: id, ScannedAt: time.Now(), ReceivedAt: time.Now(), Truncated: true, TruncatedReason: "stopped after 15 minutes"},
			[]store.SBOMComponentRow{{Ecosystem: "npm", Name: "left-pad-" + h.tag, Version: "1.0.0", Path: "/a", Kind: "library"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.st.SetAgentManaged(h.ctx, retired, false, "manual"); err != nil {
		t.Fatal(err)
	}
	get := func(handler http.HandlerFunc, path, id string) string {
		t.Helper()
		r := httptest.NewRequestWithContext(h.ctx, "GET", path, nil)
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		handler(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	for _, format := range []string{"cyclonedx", "spdx"} {
		if doc := get(h.s.handleAgentSBOMExport, "/x?format="+format, cut); !strings.Contains(doc, "stopped after 15 minutes") {
			t.Errorf("%s does not say that the scan stopped early", format)
		}
		if doc := get(h.s.handleAgentSBOMExport, "/x?format="+format, never); !strings.Contains(doc, "has not reported") {
			t.Errorf("%s does not say that there was no scan", format)
		}
		doc := get(h.s.handleSBOMExport, "/x?format="+format, "")
		if !strings.Contains(doc, cut) || strings.Contains(doc, retired) {
			t.Errorf("%s of the fleet: with the endpoint %v, with the retired one %v", format, strings.Contains(doc, cut), strings.Contains(doc, retired))
		}
	}
	// The search counts the same endpoints.
	var found sbomSearchResponse
	if err := json.Unmarshal([]byte(get(h.s.handleSBOMSearch, "/x?q=left-pad-"+h.tag, "")), &found); err != nil {
		t.Fatal(err)
	}
	if len(found.Components) != 1 || found.Components[0].Endpoints != 1 {
		t.Errorf("found %+v", found.Components)
	}
}
