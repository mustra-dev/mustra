package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/mustra-dev/mustra/internal/store"
)

// endpointActionRoutes is every route that sends work to endpoints, or
// saves a definition the server will later send unattended, with how its
// request names its targets. routeTable.Handle wraps each of these in the
// shared gate (action_authz.go) inside its permission check, and refuses
// to start if one is registered without a permission wrapper.
//
// Adding a route that reaches the bus means adding it here;
// TestEndpointActionRoutesAreGated lists the handlers that dispatch and
// fails when one is registered without a gate.
func (s *Server) endpointActionRoutes() map[string]actionSpec {
	explicitThen := explicitOnlyHandledByCaller
	return map[string]actionSpec{
		// --- deployment ---------------------------------------------------
		// These handlers resolve applicability themselves and call
		// authorizeEndpointAction again with the final list (narrowing a
		// fleet-wide run, then approvals). The gate refuses named
		// endpoints out of reach before any work is done.
		"POST /api/deploy/run":                                     {Module: "deploy", Resolve: explicitThen("agent_ids")},
		"POST /api/deploy/preview":                                 {Module: "deploy", Resolve: explicitThen("agent_ids")},
		"POST /api/deploy/jobs/{job}/cancel":                       {Resolve: over("job", (*Server).deployJobReach)},
		"POST /api/deploy/test":                                    {Module: "deploy", Resolve: explicitThen("agent_ids")},
		"POST /api/software/deploy":                                {Module: "deploy", Resolve: explicitThen("agent_ids")},
		"POST /api/software-inventory/product/{key}/remove-unused": {Module: "deploy", Resolve: explicitThen()},
		"POST /api/patches/deploy":                                 {Module: "patches", Resolve: explicitThen("target_agents", "target_agent")},
		"POST /api/patches/deploy/preview":                         {Module: "patches", Resolve: explicitThen("target_agents", "target_agent")},
		"POST /api/playbooks/{id}/run":                             {Module: "playbooks", Resolve: explicitThen("agent_ids")},
		"POST /api/shell/sessions":                                 {Module: "shell", Resolve: explicitThen("agent_id")},
		"POST /api/remote/sessions":                                {Module: "shell", Resolve: explicitThen("agent_id")},
		"POST /api/certificates/managed":                           {Module: "deploy", Resolve: explicitThen("agent_id")},
		"PUT /api/certificates/managed/{id}":                       {Module: "deploy", Resolve: resolveManagedCertEdit},
		"POST /api/certificates/managed/{id}/renew":                {Module: "deploy", Resolve: resolveManagedCert},
		"POST /api/certificates/managed/{id}/upload":               {Module: "deploy", Resolve: resolveManagedCert},
		// Neither always reaches the endpoint, but both decide over the
		// certificate its services run on, and a revocation can install a
		// replacement there first.
		"DELETE /api/certificates/managed/{id}":     {Module: "deploy", Resolve: resolveManagedCert},
		"POST /api/certificates/issued/{id}/revoke": {Module: "deploy", Resolve: resolveIssuedCert},
		// An app credential in push mode names an endpoint its renewal
		// writes to and runs a reload command on, unattended once saved.
		"POST /api/certificates/apps/credentials":            {Module: "deploy", Resolve: resolveAppCredSave},
		"PUT /api/certificates/apps/credentials/{id}":        {Module: "deploy", Resolve: resolveAppCredEdit},
		"POST /api/certificates/apps/credentials/{id}/renew": {Module: "deploy", Resolve: resolveAppCredRenew},
		"DELETE /api/certificates/apps/credentials/{id}":     {Module: "deploy", Resolve: resolveAppCredRenew},
		// Reading a secret that opens an endpoint, or that it holds, is
		// recorded as access to that endpoint and needs rights over it.
		"GET /api/certificates/apps/credentials/{id}/download": {Resolve: resolveAppCredRenew},
		"POST /api/enforce/recovery-keys/{agent}/{key}/reveal": {Resolve: pathAgent("agent")},
		"POST /api/mdm/commands/{id}/reveal-pin":               {Resolve: resolveMDMPIN},
		"POST /api/jump/requests":                              {Module: "shell", Resolve: explicitThen("agent_id")},
		// Ownership and the Jump Gate window are the handler's; the gate
		// re-applies rights and the shell action group per command.
		"POST /api/shell/sessions/{id}/exec": {Module: "shell", Resolve: resolveShellSession},

		// --- single-endpoint actions --------------------------------------
		"POST /api/agents/{id}/apply-patches": {Module: "patches", Resolve: pathAgent("id")},
		"POST /api/agents/{id}/kill-process":  {Module: "shell", Resolve: pathAgent("id")},
		// Quarantine and release act on exactly the endpoint in the URL,
		// inside management rights and the live-response (shell) module's
		// ceiling and approval policies, like killing a process.
		"POST /api/agents/{id}/quarantine":         {Module: "shell", Resolve: pathAgent("id")},
		"POST /api/agents/{id}/quarantine/release": {Module: "shell", Resolve: pathAgent("id")},
		// Several named endpoints, never the fleet: each is checked as if
		// it were quarantined on its own.
		"POST /api/quarantine/bulk": {Module: "shell", Resolve: bodyAgentsRequired("agent_ids")},
		// A wake sends magic packets from relays on the targets' subnets;
		// the targets must be in the requester's management rights (a
		// group is narrowed to them) and relays are chosen only among
		// endpoints they manage (wake_api.go). No module: nothing runs on
		// an endpoint, so there is no action group or approval to apply.
		"POST /api/wake":         {Resolve: resolveWake, NarrowField: "agent_ids"},
		"POST /api/wake/preview": {Resolve: resolveWake, NarrowField: "agent_ids"},
		// Forensic evidence leaves the endpoint: its own module, so an
		// wait for a second person (evidence_api.go).
		"POST /api/agents/{id}/evidence": {Module: "evidence", Resolve: resolveEvidenceRequest},
		"POST /api/evidence/bulk":        {Module: "evidence", Resolve: resolveEvidenceBulk},
		"POST /api/agents/{id}/update":   {Module: "deploy", Resolve: pathAgent("id")},
		// Intune restarts or syncs the endpoint: an act on it, gated like one.
		"POST /api/agents/{id}/intune/{action}": {Module: "deploy", Resolve: pathAgent("id")},
		// Apple MDM: the Mac's linked endpoint (mdm_api.go). Locking and
		// erasing are also always parked for a second person.
		"POST /api/mdm/devices/{id}/commands":                  {Module: "mdm", Resolve: resolveMDMDevice},
		"DELETE /api/mdm/devices/{id}":                         {Resolve: resolveMDMDevice},
		"POST /api/mdm/devices/{id}/commands/{command}/cancel": {Resolve: resolveMDMDevice},
		// Read-only and profile commands to several Macs, never the fleet:
		// each linked endpoint is checked as if it were named on its own.
		"POST /api/mdm/commands":                    {Module: "mdm", Resolve: resolveMDMBulk},
		"POST /api/mdm/devices/{id}/renew-identity": {Module: "mdm", Resolve: resolveMDMDevice},
		mdmDeclareRoute:                             {Module: "mdm", Resolve: resolveMDMOSUpdate},
		mdmWithdrawRoute:                            {Module: "mdm", Resolve: resolveMDMWithdraw},
		mdmUpdatesRoute:                             {Module: "mdm", Resolve: resolveMDMUpdates(false)},
		mdmUpdatesPreviewRoute:                      {Module: "mdm", Resolve: resolveMDMUpdates(true)},
		// A standing policy restarts Macs with nobody watching, so unlike the
		// definitions below, putting one to work waits for approval. The
		// module is the resolver's: deleting one needs none.
		mdmPolicyCreateRoute:            {Resolve: resolveMDMPolicy},
		mdmPolicyPreviewRoute:           {Resolve: resolveMDMPolicy},
		mdmPolicyUpdateRoute:            {Resolve: resolveMDMPolicy},
		mdmPolicyDeleteRoute:            {Resolve: resolveMDMPolicy},
		"POST /api/sensors/custom/test": {Module: "deploy", Resolve: bodyAgentsOrFleet([]string{"agent_id"}, nil, false)},
		// The endpoint's own record and settings: management rights only.
		"POST /api/agents/{id}/sensor-interval": {Resolve: pathAgent("id")},
		// Reimaging erases the endpoint: exactly the one in the URL, and the
		// handler always parks it for approval (provisioning_reimage.go).
		"POST /api/agents/{id}/reimage":         {Module: "provisioning", Resolve: resolveReimage},
		"DELETE /api/agents/{id}":               {Resolve: pathAgent("id")},
		"POST /api/agents/{id}/managed":         {Resolve: pathAgent("id")},
		"PUT /api/agents/{id}/attributes":       {Resolve: pathAgent("id")},
		"DELETE /api/agents/{id}/wake-password": {Resolve: pathAgent("id")},
		// Revoking a credential cuts the endpoint off the bus until it is
		// re-enrolled, and criticality reweights its risk for everyone: both
		// are acts on that endpoint, so both stay inside management rights.
		"POST /api/agents/{id}/revoke-credential": {Resolve: pathAgent("id")},
		"POST /api/risk/criticality":              {Resolve: bodyAgentsOrFleet([]string{"agent_id"}, nil, false)},

		// --- fleet-wide actions -------------------------------------------
		"POST /api/agents/update-outdated": {Module: "deploy", Resolve: fleetOnly},
		// A root set to every endpoint keeps reaching endpoints enrolled
		// later, unattended: a fleet-wide definition.
		"POST /api/certificates/trust/{id}": {Module: "deploy", Resolve: fleetOnly},
		// Each endpoint's own benchmark; named endpoints, else the fleet.
		"POST /api/compliance/scan": {Resolve: bodyAgentsOrFleet([]string{"agent_ids"}, nil, true), NarrowField: "agent_ids"},
		// An SBOM rescan walks each endpoint's disks; it runs nothing, so
		// management rights decide its reach, like a benchmark scan.
		"POST /api/sbom/scan": {Resolve: bodyAgentsOrFleet([]string{"agent_ids"}, []string{"group_ids"}, true), NarrowField: "agent_ids"},
		// A YARA scan reads files on the endpoints it names (else the
		// fleet or groups in reach) and reports matched snippets back.
		"POST /api/hunt/rules/scan": {Resolve: bodyAgentsOrFleet([]string{"agent_ids"}, []string{"group_ids"}, true), NarrowField: "agent_ids"},
		// Reading process memory is gated like collecting it, and names its
		// endpoints one by one (yara_memory.go).
		"POST /api/hunt/rules/scan-memory": {Module: "evidence", Resolve: resolveYaraMemoryScan},
		// Stopping work needs no approval and no action group, as with a scan.
		"POST /api/discover/surveys/{id}/cancel": {Resolve: resolveNetSurveyCancel},
		"POST /api/hunt/rule-scans/{id}/cancel":  {Resolve: resolveYaraScanCancel},
		"POST /api/clients/upgrade":              {Module: "deploy", Resolve: fleetOnly},
		"POST /api/clients/profiles/apply":       {Resolve: fleetOnly},
		"PUT /api/deploy/settings":               {Resolve: fleetOnly},
		// Automatic threat patching reaches the whole fleet on its own.
		"PUT /api/threat-settings":               {Module: "patches", Resolve: definition(fleetOnly)},
		"POST /api/integrity/watch-status/apply": {Resolve: fleetOnly},
		"POST /api/compliance/policies/{id}/run": {Resolve: fleetOnly},
		"POST /api/enforce/policies/{id}/run":    {Module: "enforce", Resolve: resolveEnforceRun},
		"POST /api/reveal/rules/{id}/run":        {Module: "reveal", Resolve: resolveRevealRun, NarrowField: "agent_ids"},
		"POST /api/agents/{id}/reveal/files":     {Module: "reveal", Resolve: resolveRevealFile},
		"PUT /api/agents/{id}/reveal/label":      {Resolve: pathAgent("id")},
		"POST /api/reveal/search":                {Module: "reveal", Resolve: bodyAgentsOrFleet([]string{"agent_ids"}, []string{"group_ids"}, true), NarrowField: "agent_ids"},
		"POST /api/eun/{id}/send":                {Module: "deploy", Resolve: bodyAgentsOrFleet([]string{"agent_ids"}, nil, true), NarrowField: "agent_ids"},
		"POST /api/surveys/{id}/send":            {Module: "deploy", Resolve: bodyAgentsOrFleet([]string{"agent_ids"}, []string{"group_id"}, false)},
		"POST /api/schedules/{id}/run":           {Module: "deploy", Resolve: resolveScheduledActionRun},
		"POST /api/catalog/requests/{id}/decide": {Module: "deploy", Resolve: resolveCatalogDecision},
		// Taking a grant back is within reach of whoever could give it.
		"POST /api/catalog/requests/{id}/revoke": {Module: "deploy", Resolve: resolveCatalogDecision},
		// A network survey's run puts probes on the network from each of
		// its endpoints.
		"POST /api/discover/surveys/{id}/run": {Module: "discover", Resolve: resolveNetSurveyRun},

		// --- definitions the server runs later, unattended ----------------
		// Saving one is checked against what it targets now; no approval
		// is asked for (nothing runs yet), and the unattended runs apply
		// the module's action group when they fire.
		"POST /api/schedules":             {Module: "deploy", Resolve: definition(edit(resolveScheduledActionBody, (*Server).scheduleReach))},
		"PUT /api/schedules/{id}":         {Module: "deploy", Resolve: definition(edit(resolveScheduledActionBody, (*Server).scheduleReach))},
		"DELETE /api/schedules/{id}":      {Resolve: over("id", (*Server).scheduleReach)},
		"POST /api/patches/schedules":     {Module: "patches", Resolve: definition(bodyAgentsOrFleet([]string{"target_agents", "target_agent"}, nil, false))},
		"PUT /api/patches/schedules/{id}": {Module: "patches", Resolve: definition(resolvePatchScheduleEdit)},
		// A repository list assignment points endpoints at the package
		// repositories their scans and patch runs then install from, as
		// root: an action on every endpoint it matches.
		"POST /api/patches/list-assignments":        {Module: "patches", Resolve: definition(resolvePatchListAssignment)},
		"DELETE /api/patches/list-assignments/{id}": {Resolve: over("id", (*Server).repoAssignmentReach)},
		"DELETE /api/patches/lists/{id}":            {Resolve: over("id", (*Server).repoListReach)},
		// An application probe is a connection the endpoint makes around its
		// patch jobs, and a failing one stops the job's restart.
		"POST /api/patches/probes":        {Module: "patches", Resolve: definition(resolvePatchProbeSave)},
		"PUT /api/patches/probes/{id}":    {Module: "patches", Resolve: definition(resolvePatchProbeSave)},
		"DELETE /api/patches/probes/{id}": {Module: "patches", Resolve: definition(resolvePatchProbeDelete)},
		// A patch list (allow or block) decides what its groups' endpoints
		// receive; one with no groups decides for every endpoint.
		"POST /api/patch-policies":        {Module: "patches", Resolve: definition(bodyAgentsOrFleet(nil, []string{"group_ids"}, false))},
		"PUT /api/patch-policies/{id}":    {Module: "patches", Resolve: definition(editKeepingGroups((*Server).patchPolicyReach))},
		"DELETE /api/patch-policies/{id}": {Module: "patches", Resolve: definition(resolvePatchPolicy)},
		"POST /api/patch-policies/import": {Module: "patches", Resolve: definition(resolvePatchPolicyImport)},
		// Re-enabling or deleting a schedule changes what runs unattended
		// on its endpoints, so both cost what creating it cost.
		"POST /api/patches/schedules/{id}/enabled": {Module: "patches", Resolve: definition(resolvePatchSchedule)},
		"DELETE /api/patches/schedules/{id}":       {Module: "patches", Resolve: definition(resolvePatchSchedule)},
		// An edit is also a decision over what the record reaches already
		// (action_stored.go); taking one back is only that.
		"POST /api/enforce/policies":              {Module: "enforce", Resolve: definition(edit(bodyAgentsOrFleet(nil, []string{"group_id"}, false), (*Server).enforceReach))},
		"PUT /api/enforce/policies/{id}":          {Module: "enforce", Resolve: definition(edit(bodyAgentsOrFleet(nil, []string{"group_id"}, false), (*Server).enforceReach))},
		"DELETE /api/enforce/policies/{id}":       {Resolve: over("id", (*Server).enforceReach)},
		"POST /api/enforce/policies/{id}/reset":   {Resolve: over("id", (*Server).enforceReach)},
		"POST /api/enforce/policies/{id}/rollout": {Module: "enforce", Resolve: definition(resolveEnforceRollout)},
		// Each ring applies the action group when it starts.
		"POST /api/patches/rollouts/{id}/resume":  {Resolve: over("id", (*Server).storedRolloutReach)},
		"POST /api/patches/rollouts/{id}/abort":   {Resolve: over("id", (*Server).storedRolloutReach)},
		"POST /api/software/rollouts/{id}/resume": {Resolve: over("id", (*Server).storedRolloutReach)},
		"POST /api/software/rollouts/{id}/abort":  {Resolve: over("id", (*Server).storedRolloutReach)},
		"POST /api/enforce/rollouts/{id}/resume":  {Resolve: over("id", (*Server).storedRolloutReach)},
		"POST /api/enforce/rollouts/{id}/abort":   {Resolve: over("id", (*Server).storedRolloutReach)},
		// Settings made from benchmark checks are saved into a policy the
		// server then runs unattended: the chosen one, or a new one.
		"POST /api/enforce/from-checks": {Module: "enforce", Resolve: definition(resolveEnforceFromChecks)},
		"POST /api/reveal/rules":        {Module: "reveal", Resolve: definition(edit(bodyAgentsOrFleet(nil, []string{"group_ids"}, false), (*Server).revealRuleReach))},
		"DELETE /api/reveal/rules/{id}": {Resolve: over("id", (*Server).revealRuleReach)},
		// A rule set writes its groups onto its rules, so saving one
		// targets exactly as saving a rule does; no groups means the fleet.
		"POST /api/reveal/rule-sets":        {Module: "reveal", Resolve: definition(resolveRevealSetSave)},
		"PUT /api/reveal/rule-sets/{id}":    {Module: "reveal", Resolve: definition(resolveRevealSetSave)},
		"DELETE /api/reveal/rule-sets/{id}": {Resolve: over("id", (*Server).revealSetReach)},
		// A YARA rule saved to scan on file change runs unattended on
		// every endpoint that reports one (resolveRuleSave).
		"POST /api/hunt/rules/import":          {Resolve: definition(resolveRuleSave)},
		"PUT /api/hunt/rules/{id}":             {Resolve: definition(edit(resolveRuleSave, (*Server).huntRuleReach))},
		"DELETE /api/hunt/rules/{id}":          {Resolve: over("id", (*Server).huntRuleReach)},
		"POST /api/hunt/rule-schedules":        {Resolve: definition(resolveYaraScheduleSave)},
		"PUT /api/hunt/rule-schedules/{id}":    {Resolve: definition(edit(resolveYaraScheduleSave, (*Server).huntScheduleReach))},
		"DELETE /api/hunt/rule-schedules/{id}": {Resolve: over("id", (*Server).huntScheduleReach)},
		// Acknowledging hides a finding for everybody.
		"POST /api/hunt/findings/{id}/ack":        {Resolve: over("id", findingReach(store.IOCFindings))},
		"POST /api/hunt/signal-findings/{id}/ack": {Resolve: over("id", findingReach(store.SignalFindings))},
		"POST /api/hunt/rule-findings/{id}/ack":   {Resolve: over("id", findingReach(store.RuleFindings))},
		"POST /api/integrity/changes/{id}/ack":    {Resolve: over("id", findingReach(store.IntegrityChanges))},
		// A monitor's watchlist is pushed to its groups' endpoints.
		"POST /api/integrity/monitors":        {Resolve: definition(bodyAgentsOrFleet(nil, []string{"group_ids"}, false))},
		"PUT /api/integrity/monitors/{id}":    {Resolve: definition(edit(bodyAgentsOrFleet(nil, []string{"group_ids"}, false), (*Server).monitorReach))},
		"DELETE /api/integrity/monitors/{id}": {Resolve: over("id", (*Server).monitorReach)},
		"PUT /api/watchlists/{id}":            {Resolve: over("id", (*Server).watchlistReach)},
		"DELETE /api/watchlists/{id}":         {Resolve: over("id", (*Server).watchlistReach)},
		"POST /api/sensors/custom":            {Resolve: definition(fleetOnly)},
		"PUT /api/sensors/custom/{id}":        {Resolve: definition(fleetOnly)},
		"DELETE /api/sensors/custom/{id}":     {Resolve: fleetOnly},
		// An exception takes a failed check out of its group's results.
		"POST /api/compliance/exceptions":        {Resolve: definition(bodyAgentsOrFleet(nil, []string{"group_id"}, false))},
		"DELETE /api/compliance/exceptions/{id}": {Resolve: over("id", (*Server).exceptionReach)},
		"DELETE /api/compliance/policies/{id}":   {Resolve: fleetOnly},
		// A window holds back, or lets through, deployments and patching.
		"POST /api/maintenance-windows":        {Resolve: definition(bodyAgentsOrFleet(nil, []string{"group_ids"}, false))},
		"PUT /api/maintenance-windows/{id}":    {Resolve: definition(editKeepingGroups((*Server).windowReach))},
		"DELETE /api/maintenance-windows/{id}": {Resolve: over("id", (*Server).windowReach)},
		// A machine's record decides what an endpoint's next reimage installs.
		"POST /api/provisioning/machines":          {Resolve: resolveMachineSave},
		"PUT /api/provisioning/machines/{id}":      {Resolve: edit(resolveMachineSave, (*Server).machineReach)},
		"DELETE /api/provisioning/machines/{id}":   {Resolve: over("id", (*Server).machineReach)},
		"POST /api/provisioning/machines/{id}/arm": {Resolve: over("id", (*Server).machineReach)},
		"POST /api/clients/profiles":               {Resolve: definition(bodyAgentsOrFleet(nil, []string{"group_ids"}, false))},
		"PUT /api/clients/profiles/{id}":           {Resolve: definition(editKeepingGroups((*Server).clientProfileReach))},
		"DELETE /api/clients/profiles/{id}":        {Resolve: over("id", (*Server).clientProfileReach)},

		// --- shared content ------------------------------------------------
		// These name no endpoints, and change what somebody else's schedule,
		// playbook, rollout or Self Service offer does on them
		// (action_shared.go).
		"POST /api/software":                            {Resolve: resolvePackageSave},
		"PUT /api/software/{id}":                        {Resolve: resolvePackageSave},
		"DELETE /api/software/{id}":                     {Resolve: overPackage(packageInPath, anyPackageUse)},
		"PUT /api/deploy/packages/{id}":                 {Resolve: resolvePackageSave},
		"POST /api/deploy/revisions/{revision}/publish": {Resolve: resolvePublish},
		"POST /api/deploy/revisions/{revision}/retire":  {Resolve: resolveRetire},
		"POST /api/remediations/{id}/import":            {Resolve: overPackage(remediationPackage, func(u packageUse) bool { return u.Latest })},
		"POST /api/deploy/packages/{id}/import":         {Resolve: overPackage(commandPackageInPath, anyPackageUse)},
		"DELETE /api/software/files/{fileID}":           {Resolve: overPackage(commandPackageOfFile, anyPackageUse)},
		"PUT /api/eun/{id}":                             {Resolve: overShared("id", messageUsers, (*Server).messageReach)},
		"DELETE /api/eun/{id}":                          {Resolve: overShared("id", messageUsers, (*Server).messageReach)},
		"PUT /api/deployment-plans/{id}":                {Resolve: overShared("id", planUsers, (*Server).planReach)},
		// A survey is kept with the answers of everybody it was sent to.
		"PUT /api/surveys/{id}":    {Resolve: overShared("id", "this survey was already sent to", (*Server).surveyReachSent)},
		"DELETE /api/surveys/{id}": {Resolve: overShared("id", "this survey was already sent to", (*Server).surveyReachSent)},
		"PUT /api/certificates/apps/connections/{id}": {Resolve: overShared("id",
			"this connection's credentials are already pushed to", (*Server).credConnectionReach)},
		"DELETE /api/certificates/apps/connections/{id}": {Resolve: overShared("id",
			"this connection's credentials are already pushed to", (*Server).credConnectionReach)},
		"DELETE /api/asset-attributes/{id}": {Resolve: overShared("id", "this attribute is already set on", (*Server).attributeReach)},
		// The Self Service window is the same on every endpoint.
		"PUT /api/selfservice/branding": {Resolve: definition(fleetOnly)},
		"PUT /api/selfservice/help":     {Resolve: definition(fleetOnly)},
		// A push to a host that has the agent installs it again, as root.
		"POST /api/deploy/push": {Resolve: resolvePush},

		// --- device replacement -------------------------------------------
		// Exactly one target, the new endpoint, and one approval for the
		// job; each package then goes through POST /api/software/deploy's
		// own checks, as the requester.
		"POST /api/device-replacements": {Module: "deploy", Resolve: resolveDeviceReplacement},

		// A playbook with a schedule, or with triggers, runs unattended on
		// its targets, and so does a trigger's playbook; the runs act as
		// their authors when they fire (playbook_authz.go).
		"POST /api/playbooks":                {Module: "playbooks", Resolve: definition(edit(resolvePlaybookSave, (*Server).playbookReach))},
		"PUT /api/playbooks/{id}":            {Module: "playbooks", Resolve: definition(edit(resolvePlaybookSave, (*Server).playbookReach))},
		"DELETE /api/playbooks/{id}":         {Resolve: over("id", (*Server).playbookReach)},
		"POST /api/playbook-triggers":        {Module: "playbooks", Resolve: definition(resolvePlaybookTriggerSave)},
		"PUT /api/playbook-triggers/{id}":    {Module: "playbooks", Resolve: definition(edit(resolvePlaybookTriggerSave, (*Server).triggerReach))},
		"DELETE /api/playbook-triggers/{id}": {Resolve: over("id", (*Server).triggerReach)},

		// A survey names its endpoints explicitly (never a group, so a
		// deleted group cannot widen it) and runs on them unattended.
		"POST /api/discover/surveys":        {Module: "discover", Resolve: definition(resolveNetSurveySave)},
		"PUT /api/discover/surveys/{id}":    {Module: "discover", Resolve: definition(edit(resolveNetSurveySave, (*Server).surveyReach))},
		"DELETE /api/discover/surveys/{id}": {Resolve: over("id", (*Server).surveyReach)},
	}
}

// definition marks a resolver's action as a saved definition: checked
// for reach, never parked for approval.
func definition(inner func(*Server, *http.Request, []byte) (endpointAction, error)) func(*Server, *http.Request, []byte) (endpointAction, error) {
	return func(s *Server, r *http.Request, body []byte) (endpointAction, error) {
		a, err := inner(s, r, body)
		a.ApprovalByCaller = true
		a.NarrowFleet = false
		return a, err
	}
}

func resolveEnforceRun(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	p, err := s.store.GetEnforcePolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		return endpointAction{}, err
	}
	if p == nil {
		return endpointAction{}, httpError{http.StatusNotFound, "no such policy"}
	}
	pol := *p
	// Named endpoints are checked as named; the handler refuses a list that
	// names none.
	return endpointAction{Summary: "enforce " + pol.Name, Explicit: bodyStrings(body, "agent_ids"), Fleet: func(ctx context.Context) ([]string, error) {
		agents, err := s.enforceTargets(ctx, pol)
		if err != nil {
			return nil, err
		}
		ids := make([]string, 0, len(agents))
		for _, a := range agents {
			ids = append(ids, a.AgentID)
		}
		return ids, nil
	}}, nil
}

func resolveRevealRun(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	rule, err := s.store.GetRevealRule(r.Context(), r.PathValue("id"))
	if err != nil {
		return endpointAction{}, err
	}
	if rule == nil {
		return endpointAction{}, httpError{http.StatusNotFound, "no such rule"}
	}
	groupIDs := rule.GroupIDs
	return endpointAction{Summary: "reveal " + rule.Name, Explicit: bodyStrings(body, "agent_ids"), NarrowFleet: true,
		Fleet: func(ctx context.Context) ([]string, error) {
			if len(groupIDs) > 0 {
				return s.groupMembers(ctx, groupIDs)
			}
			return s.allAgentIDs(ctx)
		}}, nil
}

func resolveScheduledActionRun(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
	act, err := s.store.GetScheduledAction(r.Context(), r.PathValue("id"))
	if err != nil {
		return endpointAction{}, err
	}
	if act == nil {
		return endpointAction{}, httpError{http.StatusNotFound, "no such schedule"}
	}
	what, err := s.scheduleRuns(r.Context(), *act)
	if err != nil {
		return endpointAction{}, httpError{http.StatusInternalServerError, err.Error()}
	}
	return endpointAction{Summary: "run schedule " + act.Name + what,
		Content: []contentRef{{Kind: "packages", ID: act.PackageID, Name: "That package"}},
		Fleet:   func(ctx context.Context) ([]string, error) { return s.scheduleTargetIDs(ctx, *act) }}, nil
}

// scheduleRuns says what a schedule runs now, to go after its name.
func (s *Server) scheduleRuns(ctx context.Context, act store.ScheduledAction) (string, error) {
	pkg, err := s.store.GetSoftwarePackage(ctx, act.PackageID)
	if err != nil || pkg == nil {
		return "", err
	}
	version := act.RevisionID
	if version == "" || act.FollowLatest {
		version = pkg.DeployRevision
	}
	rev, err := s.store.GetDeployRevision(ctx, version)
	if err != nil {
		return "", err
	}
	return ": " + act.Operation + " " + versionedName(pkg.Name, rev), nil
}

// resolveScheduledActionBody reads the body as handleUpsertScheduledAction
// does, so that what is checked is what is saved.
func resolveScheduledActionBody(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	var req saveScheduledActionRequest
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&req); err != nil {
		return endpointAction{}, httpError{http.StatusBadRequest, "invalid JSON body"}
	}
	act := req.ScheduledAction
	stored, err := s.store.GetScheduledAction(r.Context(), firstNonEmptyString(r.PathValue("id"), act.ID))
	if err != nil {
		return endpointAction{}, err
	}
	keepScheduleTargets(&act, stored)
	act.AgentIDs, act.GroupIDs = cleanIDs(act.AgentIDs), cleanIDs(act.GroupIDs)
	a := endpointAction{Fleet: func(ctx context.Context) ([]string, error) {
		ids, err := s.scheduleTargetIDs(ctx, act)
		if err != nil {
			return nil, err
		}
		// One nobody has enrolled is still named, and not theirs to name.
		known, err := s.allAgentIDs(ctx)
		for _, id := range append(slices.Clone(act.AgentIDs), act.TargetAgent) {
			if id != "" && !slices.Contains(known, id) {
				ids = append(ids, id)
			}
		}
		return ids, err
	}}
	if act.PackageID != "" {
		a.Content = []contentRef{{Kind: "packages", ID: act.PackageID, Name: "That package"}}
	}
	return a, nil
}

func resolveShellSession(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
	sess, err := s.store.GetShellSession(r.Context(), r.PathValue("id"))
	if err != nil || sess == nil {
		return endpointAction{}, httpError{http.StatusNotFound, "no such session"}
	}
	return endpointAction{Explicit: []string{sess.AgentID}, Summary: "shell on " + sess.Hostname, ApprovalByCaller: true}, nil
}

func resolveCatalogDecision(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
	cr, err := s.store.GetCatalogRequest(r.Context(), r.PathValue("id"))
	if err != nil {
		return endpointAction{}, err
	}
	if cr == nil {
		return endpointAction{}, httpError{http.StatusNotFound, "no such request"}
	}
	return endpointAction{Explicit: []string{cr.AgentID}, Summary: "catalog request " + cr.ItemName,
		// Deciding is itself the approval step for a Self Service
		// request; parking it for a second one would be circular.
		ApprovalByCaller: true}, nil
}

func resolveManagedCert(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
	mc, err := s.store.GetManagedCert(r.Context(), r.PathValue("id"))
	if err != nil || mc == nil {
		return endpointAction{}, httpError{http.StatusNotFound, "no such managed certificate"}
	}
	// Renew now is itself the approval for a renewal waiting on one, and
	// an upload is the operator supplying the renewal by hand.
	verb := "renew certificate "
	if strings.HasSuffix(r.URL.Path, "/upload") {
		verb = "install uploaded certificate "
	}
	if r.Method == http.MethodDelete {
		verb = "stop managing certificate "
	}
	return endpointAction{Explicit: []string{mc.AgentID}, Summary: verb + mc.Name, ApprovalByCaller: true}, nil
}

// resolveManagedCertEdit names the endpoint the request asks for and the one
// the certificate is on now: moving it away is a decision over both.
func resolveManagedCertEdit(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	a, err := resolveManagedCert(s, r, body)
	if err != nil {
		return a, err
	}
	a.Summary = "change certificate" + strings.TrimPrefix(a.Summary, "renew certificate")
	a.Explicit = append(a.Explicit, bodyStrings(body, "agent_id")...)
	return a, nil
}

// resolveAppCredEdit does the same for the endpoint a credential is pushed to.
func resolveAppCredEdit(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	now, err := resolveAppCredRenew(s, r, body)
	if err != nil {
		return now, err
	}
	a, err := resolveAppCredSave(s, r, body)
	a.Explicit = append(a.Explicit, now.Explicit...)
	return a, err
}

// resolveIssuedCert names the endpoint an issued certificate was made for,
// and the one a replacement would go to when that has changed since.
func resolveIssuedCert(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
	c, err := s.store.GetCertIssuance(r.Context(), r.PathValue("id"))
	if err != nil {
		return endpointAction{}, err
	}
	if c == nil {
		return endpointAction{}, httpError{http.StatusNotFound, "no such certificate"}
	}
	a := endpointAction{Summary: "revoke certificate " + c.Name, ApprovalByCaller: true}
	if c.AgentID != "" {
		a.Explicit = append(a.Explicit, c.AgentID)
	}
	mc, err := s.store.GetManagedCert(r.Context(), c.ManagedCertID)
	if err != nil {
		return endpointAction{}, err
	}
	if mc != nil && mc.AgentID != "" && mc.AgentID != c.AgentID {
		a.Explicit = append(a.Explicit, mc.AgentID)
	}
	return a, nil
}

// resolvePatchSchedule names what a stored patch schedule reaches: the
// endpoints it selected, or every endpoint its OS, site and vulnerability
// filters match.
// resolvePatchListAssignment names the endpoints an assignment reaches:
// the one it names, or every endpoint at its site and on its platform.
func resolvePatchListAssignment(s *Server, _ *http.Request, body []byte) (endpointAction, error) {
	var b createPatchListAssignmentRequest
	_ = json.Unmarshal(body, &b)
	a := endpointAction{Summary: "assign repository list"}
	if b.TargetAgent != "" {
		a.Explicit = []string{b.TargetAgent}
		return a, nil
	}
	a.Fleet = func(ctx context.Context) ([]string, error) {
		agents, err := s.store.ListAgents(ctx, s.staleAfter())
		if err != nil {
			return nil, err
		}
		var ids []string
		for _, ag := range agents {
			if patchListAssignmentMatches(b, ag) {
				ids = append(ids, ag.AgentID)
			}
		}
		return ids, nil
	}
	return a, nil
}

// resolveAppCredSave names the endpoint an app credential is pushed to:
// saving one in push mode is what later writes the file and runs its
// reload command there, unattended.
func resolveAppCredSave(_ *Server, _ *http.Request, body []byte) (endpointAction, error) {
	var b struct {
		Mode        string `json:"mode"`
		PushAgentID string `json:"push_agent_id"`
		AppName     string `json:"app_name"`
	}
	_ = json.Unmarshal(body, &b)
	a := endpointAction{Summary: "app credential " + b.AppName, ApprovalByCaller: true}
	if b.Mode == "push" && b.PushAgentID != "" {
		a.Explicit = []string{b.PushAgentID}
	}
	return a, nil
}

// resolveAppCredRenew names the endpoint a renewal pushes to. Renewing is
// itself the approval step, as for a managed certificate.
func resolveAppCredRenew(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
	c, err := s.store.GetAppCredential(r.Context(), r.PathValue("id"))
	if err != nil {
		return endpointAction{}, err
	}
	if c == nil {
		return endpointAction{}, httpError{http.StatusNotFound, "no such credential"}
	}
	verb := "renew app credential "
	if r.Method == http.MethodDelete {
		verb = "delete app credential "
	}
	if r.Method == http.MethodGet {
		verb = "download app credential "
	}
	a := endpointAction{Summary: verb + c.AppName, ApprovalByCaller: true}
	if c.Mode == "push" && c.PushAgentID != "" {
		a.Explicit = []string{c.PushAgentID}
	}
	return a, nil
}

func resolvePatchSchedule(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
	sched, err := s.store.GetPatchSchedule(r.Context(), r.PathValue("id"))
	if err != nil {
		return endpointAction{}, err
	}
	if sched == nil {
		return endpointAction{}, httpError{http.StatusNotFound, "no such schedule"}
	}
	a := endpointAction{Summary: "patch schedule " + sched.Name}
	switch {
	case len(sched.TargetAgents) > 0:
		a.Explicit = sched.TargetAgents
	case sched.TargetAgent != "":
		a.Explicit = []string{sched.TargetAgent}
	default:
		a.Fleet = func(ctx context.Context) ([]string, error) {
			agents, err := s.resolvePatchTargets(ctx, sched.TargetOS, sched.TargetSite, "", sched.TargetVulnID)
			if err != nil {
				return nil, err
			}
			ids := make([]string, 0, len(agents))
			for _, ag := range agents {
				ids = append(ids, ag.AgentID)
			}
			return ids, nil
		}
	}
	return a, nil
}

// resolvePatchScheduleEdit names what an edit reaches: the endpoints the
// schedule has now, which it may stop patching (what deleting it costs), and
// the ones the body gives it (what creating it costs).
func resolvePatchScheduleEdit(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	was, err := resolvePatchSchedule(s, r, body)
	if err != nil {
		return endpointAction{}, err
	}
	will, err := bodyAgentsOrFleet([]string{"target_agents", "target_agent"}, nil, false)(s, r, body)
	if err != nil {
		return endpointAction{}, err
	}
	a := endpointAction{Summary: was.Summary}
	if len(was.Explicit) > 0 && len(will.Explicit) > 0 {
		a.Explicit = cleanIDs(slices.Concat(was.Explicit, will.Explicit))
		return a, nil
	}
	a.Fleet = func(ctx context.Context) ([]string, error) {
		var ids []string
		for _, side := range []endpointAction{was, will} {
			if len(side.Explicit) > 0 {
				ids = append(ids, side.Explicit...)
				continue
			}
			reached, err := side.Fleet(ctx)
			if err != nil {
				return nil, err
			}
			ids = append(ids, reached...)
		}
		return cleanIDs(ids), nil
	}
	return a, nil
}

// resolvePatchPolicy names what a stored patch list covers: its groups'
// members, or every endpoint when it has none.
func resolvePatchPolicy(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
	p, err := s.store.GetPatchPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		return endpointAction{}, err
	}
	if p == nil {
		return endpointAction{}, httpError{http.StatusNotFound, "no such patch list"}
	}
	groupIDs := p.GroupIDs
	return endpointAction{Summary: "patch list " + p.Name, Fleet: func(ctx context.Context) ([]string, error) {
		if len(groupIDs) > 0 {
			return s.groupMembers(ctx, groupIDs)
		}
		return s.allAgentIDs(ctx)
	}}, nil
}

// resolvePatchPolicyImport names what an imported file of patch lists
// covers, resolving each list's groups by name as the import does. A
// group this server does not have is refused here rather than dropped:
// dropped, the list would silently cover every endpoint.
func resolvePatchPolicyImport(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	var in importPatchPoliciesRequest
	if err := json.Unmarshal(body, &in); err != nil {
		return endpointAction{}, httpError{http.StatusBadRequest, "invalid import file"}
	}
	groups, err := s.store.ListComputerGroups(r.Context())
	if err != nil {
		return endpointAction{}, err
	}
	fleet := false
	var groupIDs []string
	for _, item := range in.PatchLists {
		if len(item.Groups) == 0 {
			fleet = true
			continue
		}
		for _, gname := range item.Groups {
			gid, ok := patchPolicyGroupID(groups, gname)
			if !ok {
				return endpointAction{}, httpError{http.StatusBadRequest,
					fmt.Sprintf("%s: no group named %q here; create it first, or remove it from the file", item.Name, gname)}
			}
			groupIDs = append(groupIDs, gid)
		}
	}
	return endpointAction{Summary: "import patch lists", Fleet: func(ctx context.Context) ([]string, error) {
		if fleet || len(groupIDs) == 0 {
			return s.allAgentIDs(ctx)
		}
		return s.groupMembers(ctx, groupIDs)
	}}, nil
}

// resolveEvidenceRequest names the one endpoint evidence is taken from,
// and says what is taken, so an approver reads "collect memory of sshd
// (pid 812) from web-01" rather than a URL.
func resolveEvidenceRequest(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	id := r.PathValue("id")
	if id == "" {
		return endpointAction{}, httpError{http.StatusBadRequest, "an endpoint id is required"}
	}
	var b collectEvidenceRequest
	_ = json.Unmarshal(body, &b)
	host := id
	if s.store != nil {
		if h, err := s.store.GetAgentHostname(r.Context(), id); err == nil && h != "" {
			host = h
		}
	}
	label := evidenceLabel(store.Evidence{Kind: b.Kind, Paths: b.Paths, PID: b.PID, ProcessName: b.ProcessName})
	return endpointAction{Explicit: []string{id}, Summary: label + " from " + host}, nil
}
