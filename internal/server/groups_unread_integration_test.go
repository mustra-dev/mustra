package server

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Left out of a group without a word.
func TestGroupsNameEndpointsWhoseDataCannotBeRead(t *testing.T) {
	s, _, ids := rolloutFixture(t)
	pool := testPool(t)
	for id, data := range map[string]string{ids[0]: `"not rows"`, ids[1]: `[{"name":"nginx"}]`} {
		for _, sensor := range []proto.SensorKind{proto.SensorServices, proto.SensorDirectory} {
			if _, err := pool.Exec(t.Context(), `INSERT INTO agent_sensor_data (agent_id, sensor, collected_at, data) VALUES ($1,$2,now(),$3)`, id, sensor, data); err != nil {
				t.Fatal(err)
			}
		}
	}
	w := callSave(s.handlePreviewComputerGroup, "POST", "/api/groups/preview", "", `{"match_mode":"any","rules":[{"field":"services.name","op":"equals","value":"nginx"},{"field":"directory.domain","op":"equals","value":"x"}]}`)
	var got previewComputerGroupResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	i := slices.IndexFunc(got.Unread, func(u unreadSnapshots) bool { return u.AgentID == ids[0] })
	if i < 0 || !slices.Equal(got.Unread[i].Sensors, []string{"services", "directory"}) {
		t.Errorf("unread = %+v", got.Unread)
	}
	if slices.ContainsFunc(got.Unread, func(u unreadSnapshots) bool { return u.AgentID == ids[1] }) {
		t.Error("an endpoint that was read is listed")
	}
}
