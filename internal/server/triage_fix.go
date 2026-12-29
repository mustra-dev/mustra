package server

// Fix one: from a triage item, run an existing package, playbook or
// Enforce policy, or install patches, on the item's endpoint and nothing
// else.
//
// The run goes through the ordinary route (triageFixKinds names them) as
// it is registered in the route table: its permission check
// (deploy.manage, or patches.manage for patches), then the shared action gate
// (management rights, the module's action group, content sets, approval
// policies), then its handler. The triage route only fills in the target,
// and the target is the item's endpoint alone: the body is built here, so
// no field a caller sends can add a group, the fleet or a second endpoint.
// What the run did is read from the run itself (store.TriageFix.Outcome).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// triageFixRequest is the body of POST /api/triage/items/{id}/fix.
type triageFixRequest struct {
	// Kind is package (a software or action package, through Deploy),
	// playbook, patches or enforce.
	Kind string `json:"kind" api:"required"`
	// PackageID, RevisionID, Operation and Parameters are a package run's,
	// as POST /api/deploy/run takes them. Operation defaults to run for an
	// action package and install for software; RevisionID to the
	// package's published revision.
	PackageID  string            `json:"package_id,omitempty"`
	RevisionID string            `json:"revision_id,omitempty"`
	Operation  string            `json:"operation,omitempty"`
	Parameters map[string]string `json:"parameters,omitempty"`
	// PlaybookID is the playbook to run.
	PlaybookID string `json:"playbook_id,omitempty"`
	// Patches narrows a patches fix to these packages or updates; left out,
	// every pending update the patch lists allow is installed. Maintenance
	// windows apply either way.
	Patches []string `json:"patches,omitempty"`
	// RestartMode is a patches fix's: none (the default), if_required or
	// always.
	RestartMode string `json:"restart_mode,omitempty"`
	// PolicyID is the Enforce policy to run. It has to be in enforce mode
	// and to target the endpoint.
	PolicyID string `json:"policy_id,omitempty"`
}

// triagePatchFix is what a patches fix keeps, to repeat it elsewhere.
type triagePatchFix struct {
	Patches     []string `json:"patches,omitempty"`
	RestartMode string   `json:"restart_mode,omitempty"`
}

// triageFixKinds are the kinds of fix: the access module and permission of
// the route each one runs through.
var triageFixKinds = map[string]struct{ module, perm string }{
	"package":  {"deploy", auth.PermDeployManage},
	"playbook": {"playbooks", auth.PermDeployManage},
	"patches":  {"patches", auth.PermPatchesManage},
	"enforce":  {"enforce", auth.PermDeployManage},
}

const triageFixKindsError = `kind is "package", "playbook", "patches" or "enforce"`

// triageFixResponse is what POST /api/triage/items/{id}/fix answers.
type triageFixResponse struct {
	Fix     store.TriageFix `json:"fix"`
	Message string          `json:"message"`
}

// triageRoute is one call of an existing route on the item's behalf.
type triageRoute struct {
	pattern    string // as registered, e.g. "POST /api/deploy/run"
	path       string
	pathValues map[string]string
	body       []byte
	module     string // the access module the route's gate applies
	name       string // the package's or playbook's name, for people
	refID      string
	// template is body without its targets, kept on the fix so the same
	// operation can be asked for on other endpoints.
	template []byte
}

// triageFixRoute builds the route call for a fix on exactly these
// endpoints.
func (s *Server) triageFixRoute(ctx context.Context, req triageFixRequest, agentIDs []string) (triageRoute, error) {
	switch req.Kind {
	case "package":
		pkg, err := s.store.GetSoftwarePackage(ctx, strings.TrimSpace(req.PackageID))
		if err != nil {
			return triageRoute{}, err
		}
		if pkg == nil {
			return triageRoute{}, httpError{http.StatusNotFound, "no such package"}
		}
		op := strings.TrimSpace(req.Operation)
		if op == "" {
			op = "install"
			if pkg.Kind == "action" {
				op = "run"
			}
		}
		tmpl := deployRequest{PackageID: pkg.ID, RevisionID: strings.TrimSpace(req.RevisionID), Operation: op, Parameters: req.Parameters}
		template, _ := json.Marshal(tmpl)
		tmpl.AgentIDs = agentIDs
		body, _ := json.Marshal(tmpl)
		return triageRoute{pattern: "POST /api/deploy/run", path: "/api/deploy/run", body: body, module: "deploy",
			name: pkg.Name, refID: pkg.ID, template: template}, nil
	case "playbook":
		pb, err := s.store.GetPlaybook(ctx, strings.TrimSpace(req.PlaybookID))
		if err != nil {
			return triageRoute{}, err
		}
		if pb == nil {
			return triageRoute{}, httpError{http.StatusNotFound, "no such playbook"}
		}
		body, _ := json.Marshal(runPlaybookRequest{AgentIDs: agentIDs})
		return triageRoute{pattern: "POST /api/playbooks/{id}/run", path: "/api/playbooks/" + url.PathEscape(pb.ID) + "/run",
			pathValues: map[string]string{"id": pb.ID}, body: body, module: "playbooks", name: pb.Name, refID: pb.ID,
			template: []byte("{}")}, nil
	case "patches":
		keep := triagePatchFix{Patches: cleanIDs(req.Patches), RestartMode: strings.TrimSpace(req.RestartMode)}
		if len(req.Patches) > 0 && len(keep.Patches) == 0 {
			// Names that came to nothing must not read as "all of them".
			return triageRoute{}, httpError{http.StatusBadRequest, "patches names no update"}
		}
		if len(keep.Patches) > 200 {
			return triageRoute{}, httpError{http.StatusBadRequest, "patches names at most 200 updates"}
		}
		call := deployPatchesRequest{TargetAgents: agentIDs, patchRestart: patchRestart{Mode: keep.RestartMode}}
		name := "all pending patches"
		if len(keep.Patches) > 0 {
			call.OnlyPackages = map[string][]string{}
			for _, id := range agentIDs {
				call.OnlyPackages[id] = keep.Patches
			}
			name = safeTruncate("patches: "+strings.Join(keep.Patches, ", "), 200)
		}
		body, _ := json.Marshal(call)
		template, _ := json.Marshal(keep)
		return triageRoute{pattern: "POST /api/patches/deploy", path: "/api/patches/deploy", body: body, module: "patches",
			name: name, template: template}, nil
	case "enforce":
		p, err := s.triageEnforcePolicy(ctx, req.PolicyID)
		if err != nil {
			return triageRoute{}, err
		}
		body, _ := json.Marshal(runEnforcePolicyRequest{AgentIDs: agentIDs})
		return triageRoute{pattern: "POST /api/enforce/policies/{id}/run", path: "/api/enforce/policies/" + url.PathEscape(p.ID) + "/run",
			pathValues: map[string]string{"id": p.ID}, body: body, module: "enforce", name: p.Name, refID: p.ID,
			template: []byte("{}")}, nil
	}
	return triageRoute{}, httpError{http.StatusBadRequest, triageFixKindsError}
}

// triageEnforcePolicy is a policy that can fix something: one in report
// mode only looks, and one whose group is gone targets nobody.
func (s *Server) triageEnforcePolicy(ctx context.Context, id string) (*store.EnforcePolicy, error) {
	p, err := s.store.GetEnforcePolicy(ctx, strings.TrimSpace(id))
	switch {
	case err != nil:
		return nil, err
	case p == nil:
		return nil, httpError{http.StatusNotFound, "no such Enforce policy"}
	case p.GroupDeleted:
		return nil, httpError{http.StatusConflict, "the policy " + p.Name + " targets nothing: its computer group was deleted"}
	case p.Mode != "enforce":
		return nil, httpError{http.StatusConflict, "the policy " + p.Name + " is in report mode, so running it fixes nothing"}
	}
	return p, nil
}

// protectedRoute is a route as registered in the route table: its
// permission check, its gate and its handler.
func (s *Server) protectedRoute(pattern string) http.Handler {
	if s.routeLog == nil {
		return nil
	}
	for _, e := range s.routeLog.entries {
		if e.Pattern == pattern {
			return e.Handler
		}
	}
	return nil
}

// callRoute runs a route call as the current request's caller and
// captures its answer.
func (s *Server) callRoute(r *http.Request, rt triageRoute) (*captureWriter, error) {
	h := s.protectedRoute(rt.pattern)
	if h == nil {
		return nil, fmt.Errorf("route %s is not registered", rt.pattern)
	}
	inner, err := http.NewRequestWithContext(r.Context(), http.MethodPost, rt.path, bytes.NewReader(rt.body))
	if err != nil {
		return nil, err
	}
	inner.Header.Set("Content-Type", "application/json")
	inner.RemoteAddr = r.RemoteAddr
	for k, v := range rt.pathValues {
		inner.SetPathValue(k, v)
	}
	rec := &captureWriter{header: http.Header{}}
	h.ServeHTTP(rec, inner)
	if rec.status == 0 {
		rec.status = http.StatusOK
	}
	return rec, nil
}

// triageFixFromAnswer reads the route's answer into the fix: a run, a
// request parked for approval, or a run that had nothing to do.
func triageFixFromAnswer(f *store.TriageFix, kind string, rec *captureWriter) string {
	raw := []byte(rec.body.String())
	if rec.status == http.StatusAccepted {
		var parked struct {
			RequestID string `json:"request_id"`
			Policy    string `json:"policy"`
		}
		_ = json.Unmarshal(raw, &parked)
		f.State, f.ApprovalID = "parked", parked.RequestID
		f.Detail = "waiting for approval under the policy " + parked.Policy
		return "An approval policy covers this; it runs once somebody approves it."
	}
	switch kind {
	case "patches":
		var resp deployPatchesResponse
		_ = json.Unmarshal(raw, &resp)
		f.RunID, f.State = resp.RunID, "dispatched"
		if len(resp.Started) == 0 {
			var why []string
			for _, reason := range resp.Failed {
				why = append(why, reason)
			}
			f.State, f.Detail = "skipped", strings.Join(why, "; ")
			return "Nothing was sent: " + firstNonEmpty(f.Detail, "the endpoint could not be patched")
		}
		return "Sent to the endpoint. It starts now, or when its maintenance window opens."
	case "enforce":
		var sum enforceRunSummary
		_ = json.Unmarshal(raw, &sum)
		f.State, f.Detail = triageEnforceOutcome(sum)
		return "The policy ran: " + f.Detail + "."
	case "playbook":
		var resp runPlaybookResponse
		_ = json.Unmarshal(raw, &resp)
		f.RunID, f.State = resp.RunID, "dispatched"
		return "Playbook started on the endpoint."
	}
	var resp deployRunResponse
	_ = json.Unmarshal(raw, &resp)
	f.RunID, f.State = resp.RunID, "dispatched"
	if resp.Targets == 0 {
		var why []string
		for _, sk := range resp.Skipped {
			why = append(why, firstNonEmpty(sk["reason"], sk["detail"]))
		}
		f.State, f.Detail = "skipped", strings.Join(why, "; ")
		return "Nothing was sent: " + firstNonEmpty(f.Detail, "the endpoint does not need it")
	}
	return "Sent to the endpoint."
}

// triageEnforceOutcome reads one endpoint's pass. Only settings that hold
// now, on an endpoint that answered, are a fix that worked.
func triageEnforceOutcome(sum enforceRunSummary) (state, detail string) {
	detail = fmt.Sprintf("compliant %d, fixed %d, drifted %d, failed %d, unknown %d", sum.Compliant, sum.Remediated, sum.Drifted, sum.Failed, sum.Unknown)
	switch {
	case sum.Endpoints == 0 || sum.Unreached > 0:
		return "failed", "the endpoint did not answer"
	case sum.Drifted+sum.Failed+sum.Unknown > 0 || sum.Compliant+sum.Remediated == 0:
		return "failed", detail
	}
	return "succeeded", detail
}
