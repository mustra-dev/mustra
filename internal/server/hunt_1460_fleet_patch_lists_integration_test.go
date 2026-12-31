package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// When the patch lists could not be read, the macOS update went ahead as if
// there were none, including one a list blocks.
func TestFleetMacOSUpdateWaitsForThePatchLists(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	mac := f.ids[0]
	mdmTestExec(t, `UPDATE agents SET os = 'darwin', platform_version = '15.5' WHERE agent_id = $1`, mac)
	if err := f.st.UpsertSensorData(ctx, mac, string(proto.SensorPatches), time.Now(),
		[]byte(`[{"name":"macOS Sequoia 15.6","new_version":"15.6","restart_required":true}]`)); err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int64
	fleet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		_, _ = io.WriteString(w, `{"hosts":[]}`)
	}))
	t.Cleanup(fleet.Close)
	for k, v := range map[string]string{settingFleetURL: fleet.URL, settingFleetToken: "plain:test"} {
		if err := f.st.SetSetting(ctx, k, v, "test"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.SetSetting(context.Background(), k, "", "test") })
	}
	update := func() store.AgentActionWithHost {
		t.Helper()
		run := idgen.New("run-")
		if err := f.st.RecordPatchJobRun(ctx, store.PatchJobRun{ID: run, TargetDesc: "test", AgentCount: 1, TriggeredBy: "test"}); err != nil {
			t.Fatal(err)
		}
		s.macOSUpdateViaMDM(ctx, mac, run, "")
		acts, err := f.st.ActionsForRun(ctx, run)
		if err != nil || len(acts) != 1 {
			t.Fatalf("actions %+v %v, want the macOS update", acts, err)
		}
		return acts[0]
	}

	func() {
		mdmTestExec(t, `ALTER TABLE patch_policies RENAME TO patch_policies_away`)
		defer mdmTestExec(t, `ALTER TABLE patch_policies_away RENAME TO patch_policies`)
		if a := update(); a.Status != "failed" || !strings.Contains(a.Detail, "patch lists could not be read") {
			t.Errorf("without the patch lists: %s, %q", a.Status, a.Detail)
		}
	}()
	if n := asked.Load(); n != 0 {
		t.Errorf("Fleet was asked %d times although the patch lists were unknown", n)
	}
	if a := update(); asked.Load() == 0 || !strings.Contains(a.Detail, "enrolled in Fleet") {
		t.Errorf("with the patch lists: %s, %q", a.Status, a.Detail)
	}
}
