package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

func disposableStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	st, err := Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

// A Windows path or registry key is searched as it is written.
func TestEventSearchIsLiteral(t *testing.T) {
	st := disposableStore(t)
	ctx := context.Background()
	id := idgen.New("agt-evs-")
	if err := st.UpsertOnRegister(ctx, id, proto.AgentInfo{Hostname: id, OS: "windows"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), id) })
	now := time.Now()
	if err := st.InsertProcessEvents(ctx, []ProcessEvent{
		{AgentID: id, PID: 1, Name: "a.exe", Cmdline: `C:\Windows\a_b.exe`, At: now, Kind: "start", Count: 1},
		{AgentID: id, PID: 2, Name: "c.exe", Cmdline: `C:\Tools\aXb.exe 100`, At: now, Kind: "start", Count: 1},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertRecorderEvents(ctx, []RecorderEvent{
		{AgentID: id, Kind: "registry", At: now, Count: 1, Summary: `HKLM\Software\a_b`},
		{AgentID: id, Kind: "registry", At: now, Count: 1, Summary: `HKLM\System\aXb`},
	}); err != nil {
		t.Fatal(err)
	}
	for search, want := range map[string]int{`c:\windows`: 1, `C:\`: 2, `a_b`: 1, `%`: 0, ``: 2} {
		if got, err := st.ListProcessEvents(ctx, id, search, false, 0); err != nil || len(got) != want {
			t.Errorf("process search %q: %d events, %v; want %d", search, len(got), err, want)
		}
	}
	for search, want := range map[string]int{`hklm\software`: 1, `HKLM\`: 2, `a_b`: 1, `%`: 0, ``: 2} {
		if got, err := st.ListRecorderEvents(ctx, "registry", id, search, false, 0); err != nil || len(got) != want {
			t.Errorf("recorder search %q: %d events, %v; want %d", search, len(got), err, want)
		}
	}
}

// A saved query can filter the values it shows: custom_x.name[contains y].
func TestSavedQueryFiltersACustomSensor(t *testing.T) {
	st := disposableStore(t)
	ctx := context.Background()
	c := CustomSensor{ID: idgen.New("csn-"), Name: idgen.New("filtered"), Commands: map[string]string{"linux": "echo"},
		Fields:  []proto.SensorField{{Name: "name", Type: "string"}, {Name: "size", Type: "string"}},
		Enabled: true, IntervalSeconds: 60, TimeoutSeconds: 30}
	if _, err := st.UpsertCustomSensor(ctx, c); err != nil {
		t.Fatal(err)
	}
	q := SavedQuestion{ID: idgen.New("q-"), Name: idgen.New("q"), Get: []string{c.SensorKind() + ".name[contains web]"}, MatchAll: true}
	t.Cleanup(func() {
		_ = st.DeleteSavedQuestion(context.Background(), q.ID)
		_ = st.DeleteCustomSensor(context.Background(), c.ID)
	})
	if _, err := st.UpsertSavedQuestion(ctx, q); err != nil {
		t.Fatalf("saving a query with a value filter: %v", err)
	}
	bad := q
	bad.ID, bad.Get = idgen.New("q-"), []string{c.SensorKind() + ".nope[contains web]"}
	if _, err := st.UpsertSavedQuestion(ctx, bad); err == nil {
		_ = st.DeleteSavedQuestion(ctx, bad.ID)
		t.Error("a query for a field the sensor does not have was saved")
	}
	// The field is in use, the other is not.
	unused := c
	unused.Fields = c.Fields[:1]
	if _, err := st.UpsertCustomSensor(ctx, unused); err != nil {
		t.Errorf("removing an unused field: %v", err)
	}
	used := c
	used.Fields = c.Fields[1:]
	if _, err := st.UpsertCustomSensor(ctx, used); err == nil {
		t.Error("a field the query shows was removed")
	}
}
