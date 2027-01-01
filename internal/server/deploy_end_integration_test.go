package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

// A deployment whose last event fails halfway is over in both places once the
// event is delivered again, not done as a job and running as an action.
func TestADeploymentEndsInBothPlacesOrNeither(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	j := f.queueJob(f.ids[0], "accepted", time.Minute, nil)
	f.exec(`CREATE OR REPLACE FUNCTION test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'the database went away'; END $$`)
	f.exec(fmt.Sprintf(`CREATE TRIGGER test_refuse BEFORE UPDATE ON agent_actions FOR EACH ROW WHEN (OLD.id = '%s') EXECUTE FUNCTION test_refuse()`, j.ID))
	dropped := false
	drop := func() {
		if !dropped {
			f.exec(`DROP TRIGGER IF EXISTS test_refuse ON agent_actions`)
			dropped = true
		}
	}
	t.Cleanup(drop)
	ev := proto.DeployEvent{ID: idgen.New("evt-"), JobID: j.ID, RunID: j.RunID, AgentID: j.AgentID, Status: "succeeded", Stage: "finished", Timestamp: time.Now()}
	if err := f.server().consumeDeployEvent(t.Context(), ev); err == nil {
		t.Fatal("the event was taken although its action could not be closed")
	}
	drop()
	if err := f.server().consumeDeployEvent(t.Context(), ev); err != nil {
		t.Fatal(err)
	}
	job, _ := f.jobStatus(j.ID)
	if action := f.actionStatus(j.AgentID, j.ID); job != "succeeded" || action != "succeeded" {
		t.Errorf("job %s, action %s; want both succeeded", job, action)
	}
}
