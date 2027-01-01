package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"slices"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// enabledLeftOut is what a save means when its body has no "enabled": the
// object the path names stays as it is, and a new one is on. The JSON zero
// value would switch it off, which a script that only renames something
// never asked for. get answers nil for an object that does not exist; the
// handler reports that itself.
func enabledLeftOut[T any](r *http.Request, get func(context.Context, string) (*T, error), enabled func(*T) bool) (bool, error) {
	id := r.PathValue("id")
	if id == "" {
		return true, nil
	}
	now, err := get(r.Context(), id)
	return now == nil || enabled(now), err
}

// jsonObject is a JSON object by field name.
type jsonObject = map[string]json.RawMessage

// leftOutFields fills an update's body, before anything reads it, with what
// the stored record has for every field the body leaves out: a field left
// out stays, and an empty value or null clears it. A list or object the body
// names is replaced whole.
type leftOutFields struct {
	// stored answers the record as a request would spell it, or nil for one
	// that does not exist. id is the path's, else the body's.
	stored func(s *Server, r *http.Request, id string) (any, error)
	// except are fields the handler decides about itself, and secrets.
	except []string
	// together are fields that only mean something as a set, such as what a
	// schedule targets: a body that names one replaces them all.
	together []string
	// tied are fields that belong to another's value. A body that changes
	// that one does not get them back, as with the revision of a package a
	// schedule no longer runs.
	tied map[string][]string
	// replacedWith are fields that a body naming the key replaces too, so that
	// left out they are empty: a time of day says nothing without its zone,
	// and a client that knows of no zones means UTC.
	replacedWith map[string][]string
	// sections fills the objects one level down too.
	sections bool
}

// storedBy reads the record with one of the store's getters.
func storedBy[T any](get func(*store.Store, context.Context, string) (*T, error)) func(*Server, *http.Request, string) (any, error) {
	return func(s *Server, r *http.Request, id string) (any, error) {
		now, err := get(s.store, r.Context(), id)
		if err != nil || now == nil {
			return nil, err
		}
		return now, nil
	}
}

// storedSetting is for a route that saves one server-wide setting.
func storedSetting[T any](get func(*Server, context.Context) (T, error)) func(*Server, *http.Request, string) (any, error) {
	return func(s *Server, r *http.Request, _ string) (any, error) { return get(s, r.Context()) }
}

// leftOutRoutes are the updates whose handlers read the body over zero
// values. routeTable.Handle applies it outside the action gate, so that what
// the gate checks, an approval keeps and the handler saves is one body.
func leftOutRoutes() map[string]leftOutFields {
	// Both keep the group themselves, and refuse to once it was deleted.
	clock := map[string][]string{"time_of_day": {"timezone"}}
	playbook := leftOutFields{stored: storedBy((*store.Store).GetPlaybook), except: []string{"group_id"}, replacedWith: clock}
	enforce := leftOutFields{stored: storedBy((*store.Store).GetEnforcePolicy), except: []string{"group_id", "quarantine"},
		tied: map[string][]string{"settings": {"kind", "config"}, "kind": {"config", "settings", "os"}}}
	// keepScheduleTargets keeps the targets.
	schedule := leftOutFields{stored: storedBy((*store.Store).GetScheduledAction),
		except: []string{"agent_ids", "group_ids", "target_os", "target_site", "target_agent"},
		tied:   map[string][]string{"package_id": {"revision_id", "operation", "parameters"}, "revision_id": {"follow_latest"}}, replacedWith: clock}
	software := leftOutFields{stored: storedBy((*store.Store).GetSoftwarePackage)}
	indicator := leftOutFields{stored: storedBy((*store.Store).GetIOC)}
	customSensor := leftOutFields{stored: storedBy((*store.Store).GetCustomSensor)}
	revealRule := leftOutFields{stored: storedBy((*store.Store).GetRevealRule)}
	return map[string]leftOutFields{
		// These also update through a POST that names the record in its body.
		"POST /api/playbooks":            playbook,
		"PUT /api/playbooks/{id}":        playbook,
		"POST /api/enforce/policies":     enforce,
		"PUT /api/enforce/policies/{id}": enforce,
		"POST /api/schedules":            schedule,
		"PUT /api/schedules/{id}":        schedule,
		"POST /api/software":             software,
		"PUT /api/software/{id}":         software,
		"POST /api/reveal/rules":         revealRule,
		"POST /api/hunt/iocs":            indicator,
		"PUT /api/hunt/iocs/{id}":        indicator,
		"POST /api/sensors/custom":       customSensor,
		"PUT /api/sensors/custom/{id}":   customSensor,

		"PUT /api/playbook-triggers/{id}": {stored: storedBy((*store.Store).GetPlaybookTrigger)},
		"PUT /api/patches/schedules/{id}": {stored: storedBy((*store.Store).GetPatchSchedule),
			together: []string{"target_os", "target_site", "target_agent", "target_agents", "target_vuln_id"}, replacedWith: clock},
		"PUT /api/patches/probes/{id}":   {stored: storedBy((*store.Store).GetPatchProbe)},
		"PUT /api/patch-policies/{id}":   {stored: storedBy((*store.Store).GetPatchPolicy)},
		"PUT /api/dashboard-alerts/{id}": {stored: storedBy((*store.Store).GetDashboardAlert)},
		"PUT /api/admin/integrations/{id}": {stored: storedBy((*store.Store).GetIntegration),
			tied: map[string][]string{"kind": {"config"}}},
		"PUT /api/certificates/managed/{id}":          {stored: storedBy((*store.Store).GetManagedCert)},
		"PUT /api/certificates/apps/connections/{id}": {stored: storedBy((*store.Store).GetAppCredConnection)},
		"PUT /api/certificates/apps/credentials/{id}": {stored: storedBy((*store.Store).GetAppCredential)},
		"PUT /api/asset-attributes/{id}":              {stored: storedBy((*store.Store).GetAssetAttribute)},
		"PUT /api/content-sets/{id}":                  {stored: storedBy((*store.Store).GetContentSet)},
		"PUT /api/approval-policies/{id}":             {stored: storedBy((*store.Store).GetApprovalPolicy)},
		"PUT /api/reveal/rule-sets/{id}":              {stored: storedBy((*store.Store).GetRevealRuleSet)},
		"PUT /api/maintenance-windows/{id}":           {stored: storedBy((*store.Store).GetMaintenanceWindow)},
		"PUT /api/deploy/templates/{id}": {stored: storedBy((*store.Store).GetDeploymentTemplate),
			tied: map[string][]string{"package_id": {"operation", "parameters"}}},
		"PUT /api/deploy/packages/{id}": {stored: storedPackageMetadata,
			tied: map[string][]string{"self_service_revision": {"self_service_follow_latest"}}},
		"PUT /api/tracked-products/{id}": {stored: storedBy((*store.Store).GetTrackedProduct)},
		"PUT /api/deployment-plans/{id}": {stored: storedBy((*store.Store).GetDeploymentPlan)},
		"PUT /api/clients/profiles/{id}": {stored: storedBy((*store.Store).GetClientProfile)},
		"PUT /api/hunt/signals/{id}":     {stored: storedBy((*store.Store).GetSignal)},
		"PUT /api/hunt/rules/{id}":       {stored: storedBy((*store.Store).GetDetectionRule)},
		"PUT /api/hunt/rule-schedules/{id}": {stored: storedBy((*store.Store).GetYaraSchedule),
			together: []string{"all_endpoints", "agent_ids", "group_ids"}, replacedWith: clock},
		// Its headers are sealed, and stay unless the body names them.
		"PUT /api/connect/exports/{id}": {stored: storedBy((*store.Store).GetExportConfig), except: []string{"headers"},
			tied: map[string][]string{"destination": {"target", "webhook_style"}, "source": {"saved_question_id"}}},
		"PUT /api/watchlists/{id}":             {stored: storedBy((*store.Store).GetWatchlist)},
		"PUT /api/integrity/monitors/{id}":     {stored: storedBy((*store.Store).GetIntegrityMonitor)},
		"PUT /api/integrity/labels/{id}":       {stored: storedBy((*store.Store).GetIntegrityLabel)},
		"PUT /api/threats/{id}":                {stored: storedBy((*store.Store).GetThreatBrief)},
		"PUT /api/backup-sources/{id}":         {stored: storedBy((*store.Store).GetBackupSource)},
		"PUT /api/discover/surveys/{id}":       {stored: storedNetSurvey},
		"PUT /api/mdm/update-policies/{id}":    {stored: storedBy((*store.Store).GetMDMUpdatePolicy)},
		"PUT /api/provisioning/images/{id}":    {stored: storedBy((*store.Store).GetProvisioningImage)},
		"PUT /api/provisioning/machines/{id}":  {stored: storedBy((*store.Store).GetProvisioningMachine)},
		"PUT /api/selfservice/categories/{id}": {stored: storedBy((*store.Store).GetSelfServiceCategory)},
		"PUT /api/admin/roles/{id}":            {stored: storedBy((*store.Store).GetRole)},
		"PUT /api/admin/oidc-providers/{id}": {stored: storedBy((*store.Store).GetOIDCProvider),
			except: []string{"client_secret"}},
		// A key takes over from the server's identity.
		"PUT /api/ai/connections/{id}": {stored: storedBy((*store.Store).GetAIConnection),
			tied: map[string][]string{"provider": {"base_url", "region", "project", "server_identity"}, "api_key": {"server_identity"}}},

		"PUT /api/evidence/settings":     {stored: storedSetting((*Server).readEvidenceSettings)},
		"PUT /api/telemetry":             {stored: storedSetting((*Server).readTelemetrySettings), sections: true},
		"PUT /api/deploy/settings":       {stored: storedSetting((*Server).deploySettings), sections: true},
		"PUT /api/backups/settings":      {stored: storedSetting((*Server).backupSettings)},
		"PUT /api/provisioning/settings": {stored: storedSetting((*Server).provisioningConfig)},
		"PUT /api/selfservice/branding": {stored: storedSetting(func(s *Server, ctx context.Context) (proto.SelfServiceBranding, error) {
			b, _ := s.loadSelfServiceBranding(ctx)
			return b, nil
		})},
		"PUT /api/admin/email-shared": {stored: storedSetting(func(s *Server, ctx context.Context) (emailShared, error) {
			return s.loadEmailShared(ctx), nil
		})},
	}
}

// storedPackageMetadata is the part of a package its settings form edits.
func storedPackageMetadata(s *Server, r *http.Request, id string) (any, error) {
	p, err := s.store.GetSoftwarePackage(r.Context(), id)
	if err != nil || p == nil {
		return nil, err
	}
	return deployPackageMetadataRequest{Name: p.Name, Description: p.Description, Vendor: p.Vendor, Category: p.Category,
		CategoryIDs: p.CategoryIDs, GroupIDs: p.GroupIDs, SelfService: p.SelfService, AllowRequests: p.AllowRequests,
		SelfServiceRevision: p.SelfServiceRevision, SelfServiceFollowLatest: p.SelfServiceFollowLatest,
		Enabled: p.Enabled, ExpireSeconds: p.ExpireSeconds}, nil
}

// storedNetSurvey names no SNMP secret: buildNetSurvey keeps the sealed ones
// of a survey that keeps its SNMP settings.
func storedNetSurvey(s *Server, r *http.Request, id string) (any, error) {
	n, err := s.store.GetNetworkSurvey(r.Context(), id)
	if err != nil || n == nil {
		return nil, err
	}
	var snmp *netSurveySNMPRequest
	if n.SNMPVersion != "" {
		snmp = &netSurveySNMPRequest{Version: n.SNMPVersion, User: n.SNMPUser, SecurityLevel: n.SNMPSecurityLevel,
			AuthProtocol: n.SNMPAuthProtocol, PrivProtocol: n.SNMPPrivProtocol}
	}
	return netSurveyRequest{SNMP: snmp, Name: n.Name, Enabled: n.Enabled, AgentIDs: n.AgentIDs, Subnets: n.Subnets, AllowOffLink: n.AllowOffLink,
		Protocols: n.Protocols, IntervalHours: n.IntervalHours, PacketsPerSecond: n.PacketsPerSecond, Concurrency: n.Concurrency,
		TimeoutMillis: n.TimeoutMillis, BudgetSeconds: n.BudgetSeconds}, nil
}

// errNothingToUpdate answers an update of a record that is not there.
var errNothingToUpdate = httpError{http.StatusNotFound, "there is nothing with this ID to update; it may have been deleted"}

// keepLeftOut is the middleware of leftOutFields.
func (s *Server) keepLeftOut(spec leftOutFields, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxGatedBody))
		if err != nil {
			http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		// Twice the same field, and what is filled in here could differ from
		// what the handler reads.
		if err := checkGatedBody(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if body, err = s.fillLeftOut(r, spec, body); err != nil {
			writeHTTPError(w, err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		next.ServeHTTP(w, r)
	})
}

// fillLeftOut answers the body with what it leaves out. One that is not an
// object, or a create, comes back as it is.
func (s *Server) fillLeftOut(r *http.Request, spec leftOutFields, body []byte) ([]byte, error) {
	var given jsonObject
	if json.Unmarshal(body, &given) != nil || given == nil {
		return body, nil
	}
	id := r.PathValue("id")
	if ids := bodyStrings(body, "id"); id == "" && len(ids) > 0 {
		id = ids[0]
	}
	if id == "" && r.Method == http.MethodPost {
		return body, nil
	}
	now, err := spec.stored(s, r, id)
	if err != nil {
		return body, err
	}
	if now == nil {
		if r.PathValue("id") != "" {
			// Saving would make a record of that ID: a page left open would
			// bring back what somebody deleted meanwhile.
			return nil, errNothingToUpdate
		}
		return body, nil
	}
	raw, err := json.Marshal(now)
	if err != nil {
		return nil, err
	}
	var stored jsonObject
	if err := json.Unmarshal(raw, &stored); err != nil {
		return nil, err
	}
	return json.Marshal(spec.fill(given, stored))
}

func (spec leftOutFields) fill(given, stored jsonObject) jsonObject {
	// A decoder matches names in any case, so a match here does too.
	named := make(map[string]string, len(given))
	for name := range given {
		named[foldName(name)] = name
	}
	drop := func(names []string) {
		for _, name := range names {
			delete(stored, name)
		}
	}
	drop(spec.except)
	if slices.ContainsFunc(spec.together, func(name string) bool { return named[foldName(name)] != "" }) {
		drop(spec.together)
	}
	for name, fields := range spec.replacedWith {
		if named[foldName(name)] != "" {
			drop(fields)
		}
	}
	var tied []string
	for name, fields := range spec.tied {
		if g := named[foldName(name)]; g != "" && !sameJSON(given[g], stored[name]) {
			tied = append(tied, fields...)
		}
	}
	drop(tied)
	for name, value := range stored {
		g := named[foldName(name)]
		if g == "" {
			given[name] = value
			continue
		}
		if !spec.sections {
			continue
		}
		var in, was jsonObject
		if json.Unmarshal(given[g], &in) == nil && json.Unmarshal(value, &was) == nil && in != nil && was != nil {
			if filled, err := json.Marshal(leftOutFields{}.fill(in, was)); err == nil {
				given[g] = filled
			}
		}
	}
	return given
}

// sameJSON compares two values as decoded. An empty one equals one that is
// not there, which is how a record without it is spelled.
func sameJSON(a, b json.RawMessage) bool {
	var x, y any
	_ = json.Unmarshal(a, &x)
	_ = json.Unmarshal(b, &y)
	return emptyJSON(x) && emptyJSON(y) || reflect.DeepEqual(x, y)
}

func emptyJSON(v any) bool {
	switch v := v.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case bool:
		return !v
	case float64:
		return v == 0
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}
