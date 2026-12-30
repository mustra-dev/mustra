package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestMaintenanceWindowChangesNeedRightsOverItsEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	const post, put, del = "POST /api/maintenance-windows", "PUT /api/maintenance-windows/{id}", "DELETE /api/maintenance-windows/{id}"
	window := func(groups ...string) string {
		w := store.MaintenanceWindow{ID: idgen.New("mw-"), Name: "rights", Enabled: false, GroupIDs: append([]string{}, groups...), Weekdays: []int{1}, StartTime: "02:00",
			DurationMinutes: 60, Timezone: "UTC", AppliesTo: []string{"patch"}, Interval: 1, TimeBase: "zone", CreatedBy: "test"}
		f.must(f.st.UpsertMaintenanceWindow(f.ctx, w))
		f.after(func(ctx context.Context) { _ = f.st.DeleteMaintenanceWindow(ctx, w.ID) })
		return w.ID
	}
	body := func(groups string) string {
		return `{"name":"mine","enabled":false,"group_ids":[` + groups + `],"weekdays":[1],"start_time":"02:00","duration_minutes":60}`
	}
	mine := `"` + f.mineGroup + `"`
	f.refused("a window for the fleet", post, body(""))
	f.refused("a window for them", post, body(`"`+f.bothGroup+`"`))
	for what, id := range map[string]string{"theirs": window(f.bothGroup), "the fleet's": window()} {
		f.refused(what, put, body(mine), "id", id)
		f.refused(what, del, "", "id", id)
	}
	own := window(f.mineGroup)
	f.refused("widen mine", put, body(""), "id", own)
	f.allowed("a window for mine", post, body(mine))
	f.allowed("edit mine", put, body(mine), "id", own)
	f.allowed("delete mine", del, "", "id", own)
}

func TestComplianceChangesNeedRightsOverTheEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	const post, del, delPolicy = "POST /api/compliance/exceptions", "DELETE /api/compliance/exceptions/{id}", "DELETE /api/compliance/policies/{id}"
	exception := func(group string) string {
		e, err := f.st.CreateComplianceException(f.ctx, store.ComplianceException{ID: idgen.New("cex-"), Title: "rights " + f.host, GroupID: group, Reason: "test", CreatedBy: "test"})
		f.must(err)
		f.after(func(ctx context.Context) { _, _ = f.st.DeleteComplianceException(ctx, e.ID) })
		return e.ID
	}
	body := func(group string) string {
		return `{"title":"rights ` + f.host + `","reason":"test","group_id":"` + group + `"}`
	}
	f.refused("for the fleet", post, body(""))
	f.refused("for them", post, body(f.bothGroup))
	f.refused("the fleet's", del, "", "id", exception(""))
	f.refused("theirs", del, "", "id", exception(f.bothGroup))
	f.allowed("for mine", post, body(f.mineGroup))
	f.allowed("mine", del, "", "id", exception(f.mineGroup))
	f.after(func(context.Context) { f.sql(`DELETE FROM compliance_exceptions WHERE title = $1`, "rights "+f.host) })

	id := "rights-" + f.host
	f.sql(`INSERT INTO compliance_policies (id, name, os, source, checks) VALUES ($1, $1, 'linux', 'test', '[]')`, id)
	f.after(func(context.Context) { f.sql(`DELETE FROM compliance_policies WHERE id = $1`, id) })
	f.refused("a benchmark", delPolicy, "", "id", id)
	f.op = f.requester
	f.allowed("a benchmark, with rights over the fleet", delPolicy, "", "id", id)
}

func TestDeletingACustomSensorNeedsRightsOverTheFleet(t *testing.T) {
	f := newRightsFixture(t)
	const del = "DELETE /api/sensors/custom/{id}"
	c, err := f.st.UpsertCustomSensor(f.ctx, store.CustomSensor{ID: idgen.New("cs-"), Name: "rights " + f.host, Commands: map[string]string{"linux": "true"},
		Platforms: map[string]proto.SensorPlatform{}, Fields: []proto.SensorField{}, IntervalSeconds: 3600, TimeoutSeconds: 10, CreatedBy: "test"})
	f.must(err)
	f.after(func(ctx context.Context) { _ = f.st.DeleteCustomSensor(ctx, c.ID) })
	f.refused("a sensor", del, "", "id", c.ID)
	f.op = f.requester
	f.allowed("a sensor, with rights over the fleet", del, "", "id", c.ID)
}

// A provisioning record for an endpoint's MAC address decides what its next
// reimage installs and with which administrator password.
func TestProvisioningRecordOfAnEndpointNeedsRightsOverIt(t *testing.T) {
	f := newRightsFixture(t)
	const post, put, del, arm = "POST /api/provisioning/machines", "PUT /api/provisioning/machines/{id}",
		"DELETE /api/provisioning/machines/{id}", "POST /api/provisioning/machines/{id}/arm"
	n := time.Now().UnixNano()
	mac := func() string {
		n++
		return fmt.Sprintf("52:54:%02x:%02x:%02x:%02x", byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	reports := func(agent, mac string) {
		at := time.Now().UTC()
		_, err := f.st.RecordSensorSnapshot(f.ctx, agent, string(proto.SensorNetwork), at, at, []byte(`[{"name":"eth0","mac":"`+mac+`"}]`))
		f.must(err)
	}
	machine := func(mac, agent string) string {
		m, err := f.st.SaveProvisioningMachine(f.ctx, store.ProvisioningMachine{ID: idgen.New("pmc-"), MAC: mac, Name: "rights", AgentID: agent, Variables: map[string]string{}, CreatedBy: "test"})
		f.must(err)
		f.after(func(ctx context.Context) { _, _ = f.st.DeleteProvisioningMachine(ctx, m.ID) })
		return m.ID
	}
	body := func(mac string) string { return `{"mac":"` + mac + `","name":"mine"}` }
	theirMAC, ownMAC := mac(), mac()
	reports(f.other, theirMAC)
	reports(f.mine, ownMAC)

	f.refused("a record for their MAC", post, body(theirMAC))
	f.sql(`DELETE FROM provisioning_machines WHERE mac = $1`, theirMAC)
	for what, m := range map[string][2]string{"by its MAC": {theirMAC, ""}, "by its endpoint": {mac(), f.other}} {
		id := machine(m[0], m[1])
		f.refused(what, put, body(m[0]), "id", id)
		f.refused(what, put, body(mac()), "id", id)
		f.refused(what, arm, `{"install_next_boot":false}`, "id", id)
		f.refused(what, del, "", "id", id)
	}
	unknown := machine(mac(), "")
	f.refused("move a record to their MAC", put, body(theirMAC), "id", unknown)
	f.allowed("a machine that is no endpoint", put, body(mac()), "id", unknown)
	f.allowed("a machine that is no endpoint", arm, `{"install_next_boot":false}`, "id", unknown)
	f.allowed("a machine that is no endpoint", del, "", "id", unknown)
	own := machine(ownMAC, f.mine)
	f.allowed("mine", put, body(ownMAC), "id", own)
	f.allowed("mine", del, "", "id", own)
	f.allowed("a new record for mine", post, body(ownMAC))
	f.after(func(context.Context) { f.sql(`DELETE FROM provisioning_machines WHERE mac = $1`, ownMAC) })
}
