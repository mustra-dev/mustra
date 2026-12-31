package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Deployment plans: the rings a rollout goes out through, and the rule that
// decides whether one may continue. ring_rollouts.go carries them out.

// ringPassed decides whether the rollout may continue past this ring.
// A ring with no criteria always passes — that is a staged rollout with no
// brakes, which is a legitimate thing to want but should be chosen rather
// than defaulted into.
func ringPassed(ring store.Ring, succeeded, total int) (bool, string) {
	if total == 0 {
		return false, "no endpoint in this ring reported back"
	}
	if ring.MinSuccess > 0 && succeeded < ring.MinSuccess {
		return false, "only " + itoaInt(succeeded) + " of a required " + itoaInt(ring.MinSuccess) + " succeeded"
	}
	if ring.SuccessRate > 0 {
		rate := succeeded * 100 / total
		if rate < ring.SuccessRate {
			return false, "success rate " + itoaInt(rate) + "% is below the required " + itoaInt(ring.SuccessRate) + "%"
		}
	}
	return true, ""
}

func itoaInt(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		return "-" + string(b)
	}
	return string(b)
}

// ---- HTTP ----

// listPlansResponse is what GET /api/deployment-plans answers.
type listPlansResponse struct {
	Plans []store.DeploymentPlan `json:"plans"`
}

func (s *Server) handleListPlans(w http.ResponseWriter, r *http.Request) {
	plans, err := s.store.ListDeploymentPlans(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if plans == nil {
		plans = []store.DeploymentPlan{}
	}
	writeJSONResponse(w, listPlansResponse{Plans: plans})
}

func (s *Server) handleUpsertPlan(w http.ResponseWriter, r *http.Request) {
	var body store.DeploymentPlan
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Name == "" || len(body.Rings) == 0 {
		http.Error(w, "a plan needs a name and at least one ring", http.StatusBadRequest)
		return
	}
	if body.Kind != "dynamic" {
		body.Kind = "custom"
	}
	if msg, status := s.validatePlanRings(r.Context(), &body); msg != "" {
		http.Error(w, msg, status)
		return
	}
	// A POST creates under an ID minted here, whatever the body says; a
	// PUT updates the plan it names, which must exist.
	if id := r.PathValue("id"); id != "" {
		old, err := s.store.GetDeploymentPlan(r.Context(), id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if old == nil {
			http.Error(w, "no such plan", http.StatusNotFound)
			return
		}
		body.ID = old.ID
	} else {
		body.ID = idgen.New("plan-")
		body.CreatedBy = auth.CurrentUser(r.Context()).Username
	}
	plan, err := s.store.UpsertDeploymentPlan(r.Context(), body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "deployment_plan.save", Actor: auth.CurrentUser(r.Context()).Username, Target: plan.Name, Severity: "notice",
		Detail: map[string]any{"id": plan.ID, "kind": plan.Kind, "rings": len(body.Rings)}})
	writeJSONResponse(w, plan)
}

func (s *Server) handleDeletePlan(w http.ResponseWriter, r *http.Request) {
	// A schedule rolling out through this plan would otherwise skip every
	// firing from now on; say so now rather than at three in the morning.
	users, err := s.store.SchedulesUsingPlan(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(users) > 0 {
		http.Error(w, "schedules roll out through this plan: "+strings.Join(users, ", ")+"; choose another plan for them first", http.StatusConflict)
		return
	}
	name := nameBefore(r, s.store.GetDeploymentPlan, func(x *store.DeploymentPlan) string { return x.Name })
	if err := s.store.DeleteDeploymentPlan(r.Context(), r.PathValue("id")); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.auditDeleted(r, "deployment_plan.delete", name)
	w.WriteHeader(http.StatusNoContent)
}

// maxRingWaitMinutes caps a ring's soak at thirty days: longer is a
// rollout nobody remembers starting.
const maxRingWaitMinutes = 30 * 24 * 60

// validatePlanRings refuses rings that cannot select anything or would
// select the wrong thing: each ring is either a computer group that exists
// or a percentage, never both, and its numbers are in range. It returns
// the message and status to refuse with, or "" when the plan is sound.
func (s *Server) validatePlanRings(ctx context.Context, p *store.DeploymentPlan) (string, int) {
	for i := range p.Rings {
		ring := &p.Rings[i]
		ring.Name = strings.TrimSpace(ring.Name)
		label := "ring " + itoaInt(i+1)
		if ring.Name != "" {
			label += " (" + ring.Name + ")"
		}
		switch {
		case ring.GroupID != "" && ring.Percent > 0:
			return label + " is both a computer group and a percentage; choose one", http.StatusBadRequest
		case p.Kind == "dynamic" && ring.GroupID != "":
			return label + ": a dynamic plan's rings are percentages", http.StatusBadRequest
		case ring.GroupID == "" && ring.Percent <= 0:
			return label + " needs a computer group or a percentage", http.StatusBadRequest
		case ring.Percent > 100, ring.SuccessRate < 0, ring.SuccessRate > 100:
			return label + ": percentages are 0 to 100", http.StatusBadRequest
		case ring.MinSuccess < 0, ring.WaitMinutes < 0, ring.WaitMinutes > maxRingWaitMinutes:
			return label + ": soak time is 0 to 30 days and the minimum successes cannot be negative", http.StatusBadRequest
		}
		if ring.GroupID != "" {
			g, err := s.store.GetComputerGroup(ctx, ring.GroupID)
			if err != nil {
				return err.Error(), http.StatusInternalServerError
			}
			if g == nil {
				return label + ": no such computer group", http.StatusBadRequest
			}
		}
	}
	return "", 0
}
