package server

import (
	"context"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// An endpoint too slow to confirm a survey may still show it. That is no
// failure, and its answer must not count against a total that leaves it out.
func TestASurveyTheEndpointDidNotConfirm(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	f.broker.mute[f.ids[1]], f.broker.fail[f.ids[2]] = true, true
	for name, anonymous := range map[string]bool{"named": false, "anonymous": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sv, err := f.st.UpsertSurvey(t.Context(), store.Survey{ID: "srv-" + name + f.ids[0], Name: name, Title: "How is it?", Anonymous: anonymous,
				Questions: []proto.SurveyQuestion{{ID: "q1", Kind: "rating", Text: "Happy?"}}, CreatedBy: "test"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.st.DeleteSurvey(context.Background(), sv.ID) })
			run := "run-" + sv.ID
			s.deliverSurvey(t.Context(), *sv, []store.AgentRecord{{AgentID: f.ids[0]}, {AgentID: f.ids[1]}, {AgentID: f.ids[2]}}, run, "test")

			action := map[string]string{}
			for i, want := range []string{"started", "no_response", "failed"} {
				acts, err := f.st.ListAgentActions(t.Context(), f.ids[i], 50)
				if err != nil {
					t.Fatal(err)
				}
				for _, a := range acts {
					if a.RunID == run {
						action[f.ids[i]] = a.ID
						if a.Status != want {
							t.Errorf("%s: endpoint %d: %q, want %q", name, i, a.Status, want)
						}
					}
				}
			}
			for _, id := range f.ids[:2] {
				if err := s.recordSurveyAnswers(t.Context(), proto.AgentActionResult{AgentID: id, RunID: run, ActionID: action[id], Kind: "survey", OK: true,
					Survey: &proto.SurveyAnswers{SurveyID: sv.ID, Answers: []proto.SurveyAnswer{rating("q1", 5)}}}); err != nil {
					t.Fatal(err)
				}
			}
			c, err := f.st.SurveyCounts(t.Context(), sv.ID)
			if err != nil {
				t.Fatal(err)
			}
			if c.Sent != 2 || c.Answered != 2 {
				t.Errorf("%s: %d answers of %d asked, want 2 of 2", name, c.Answered, c.Sent)
			}
			// When it was asked, not when it answered: the two times together
			// would say whose an anonymous answer is.
			if n := f.count(`SELECT count(*)::int FROM survey_sends WHERE survey_id = $1 AND agent_id = $2 AND sent_at > now() - interval '5 seconds'`, sv.ID, f.ids[1]); n != 0 {
				t.Errorf("%s: the send is dated by the answer", name)
			}
		})
	}
}
