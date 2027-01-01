package server

import (
	"log/slog"
	"strings"
	"testing"
)

// ungatedWriteRoutes are the write routes that endpointActionRoutes leaves
// out, by why a role limited to some computer groups may use them. Routes
// without a session (sign-in, webhooks, SCIM, MDM devices) have no role to
// limit and are not in the table this reads.
var ungatedWriteRoutes = map[string][]string{
	"its token decides, or a permission check of the operation it is asked for": {
		"POST /api/mcp",
	},
	"relays a remote session, which was checked when it was opened": {
		"POST /guacamole/",
		"PUT /guacamole/",
		"PATCH /guacamole/",
		"DELETE /guacamole/",
	},
	"the caller's own account, questions, dashboards, notifications and conversations": {
		"PUT /api/preferences",
		"POST /api/me/mfa/setup",
		"POST /api/me/mfa/enable",
		"POST /api/me/mfa/recovery-codes",
		"POST /api/me/mfa/disable",
		"DELETE /api/me/mcp-clients/{id}",
		"POST /api/notifications/{id}/read",
		"POST /api/dashboards",
		"POST /api/dashboards/preview",
		"PUT /api/dashboards/{id}",
		"DELETE /api/dashboards/{id}",
		"POST /api/dashboards/{id}/clone",
		"POST /api/interact/saved",
		"DELETE /api/interact/saved/{id}",
		"POST /api/oauth/authorize",
		"POST /api/ai/chat",
		"PUT /api/ai/conversations/{id}",
		"DELETE /api/ai/conversations/{id}",
	},
	"reads, previews or checks, and changes nothing": {
		"POST /api/query",
		"POST /api/sensors/custom/complete",
		"POST /api/sensors/custom/parse",
		"POST /api/sensors/custom/validate",
		"POST /api/interact/ask",
		"POST /api/certificates/upload/preview",
		"POST /api/maintenance-windows/check",
		"POST /api/triage/items/{id}/similar/preview",
		"POST /api/groups/preview",
		"POST /api/device-replacements/preview",
		"POST /api/enforce/compile",
		"POST /api/enforce/from-checks/preview",
	},
	"a server-wide setting, which Manage settings covers whatever the groups of the role": {
		"POST /api/dashboard-alerts",
		"POST /api/dashboard-alerts/evaluate",
		"PUT /api/dashboard-alerts/{id}",
		"DELETE /api/dashboard-alerts/{id}",
		"PUT /api/anomalies/settings",
		"POST /api/admin/integrations",
		"PUT /api/admin/integrations/{id}",
		"DELETE /api/admin/integrations/{id}",
		"POST /api/admin/integrations/{id}/test",
		"POST /api/certificates/alerts",
		"POST /api/certificates/alerts/test",
		"POST /api/admin/cert-authorities",
		"POST /api/admin/remote",
		"POST /api/jump/policies",
		"PUT /api/jump/policies/{id}",
		"DELETE /api/jump/policies/{id}",
		"POST /api/admin/logging",
		"POST /api/compliance/settings",
		"POST /api/assets/purge-after",
		"POST /api/content-sets",
		"PUT /api/content-sets/{id}",
		"DELETE /api/content-sets/{id}",
		"POST /api/action-groups",
		"DELETE /api/action-groups/{module}",
		"POST /api/approval-policies",
		"PUT /api/approval-policies/{id}",
		"DELETE /api/approval-policies/{id}",
		"POST /api/watchlists",
		"POST /api/integrity/labels",
		"POST /api/integrity/labels/test",
		"PUT /api/integrity/labels/{id}",
		"DELETE /api/integrity/labels/{id}",
		"POST /api/impact/recompute",
		"POST /api/directory",
		"POST /api/directory/test",
		"POST /api/directory/sync",
		"POST /api/containers/registries",
		"DELETE /api/containers/registries/{host}",
		"PUT /api/admin/mcp-oauth",
		"DELETE /api/admin/mcp-oauth/clients/{id}",
		"PUT /api/ai/settings",
		"POST /api/ai/connections",
		"PUT /api/ai/connections/{id}",
		"DELETE /api/ai/connections/{id}",
		"POST /api/ai/connections/{id}/test",
		"PUT /api/saas/settings",
		"POST /api/saas/extension",
		"DELETE /api/saas/extension",
		"POST /api/saas/apps",
		"PUT /api/saas/apps/{id}",
		"DELETE /api/saas/apps/{id}",
		"POST /api/admin/entra",
		"POST /api/admin/entra/sync",
		"POST /api/backup-status/settings",
		"POST /api/backup-sources",
		"PUT /api/backup-sources/{id}",
		"DELETE /api/backup-sources/{id}",
		"POST /api/backup-sources/{id}/poll",
		"PUT /api/telemetry",
		"POST /api/telemetry/test",
		"POST /api/discover/settings",
		"POST /api/connect/exports",
		"PUT /api/connect/exports/{id}",
		"DELETE /api/connect/exports/{id}",
		"POST /api/connect/exports/{id}/run",
		"PUT /api/agent-trust",
		"PUT /api/wake/settings",
		"PUT /api/evidence/settings",
		"POST /api/hunt/iocs",
		"PUT /api/hunt/iocs/{id}",
		"DELETE /api/hunt/iocs/{id}",
		"POST /api/hunt/signals",
		"PUT /api/hunt/signals/{id}",
		"DELETE /api/hunt/signals/{id}",
		"POST /api/hunt/signals/test",
		"POST /api/hunt/run",
		"POST /api/hunt/rules/validate",
		"POST /api/hunt/rules/test",
		"POST /api/reports",
		"PUT /api/reports/{id}",
		"DELETE /api/reports/{id}",
		"POST /api/reports/{id}/run",
		"POST /api/admin/settings",
		"POST /api/admin/mail-test",
		"PUT /api/admin/email-templates/{kind}",
		"POST /api/admin/email-templates/{kind}/preview",
		"POST /api/admin/email-templates/{kind}/test",
		"PUT /api/admin/email-shared",
		"POST /email-preview/{kind}",
		"POST /api/admin/settings/fleet-test",
		"POST /api/admin/branding",
		"POST /api/backups",
		"DELETE /api/backups/{id}",
		"PUT /api/backups/settings",
		"POST /api/backups/restore",
		"POST /api/admin/update-check",
		"POST /api/admin/oidc-providers",
		"PUT /api/admin/oidc-providers/{id}",
		"POST /api/admin/oidc-providers/{id}/enabled",
		"DELETE /api/admin/oidc-providers/{id}",
		"POST /api/admin/tokens",
		"PUT /api/admin/tokens/{id}",
		"POST /api/admin/tokens/{id}/revoke",
		"DELETE /api/admin/tokens/{id}",
		"PUT /api/mdm/settings",
		"POST /api/mdm/push-csr",
		"POST /api/mdm/push-certificate",
		"POST /api/mdm/ca",
		"POST /api/mdm/ca/rotate",
		"POST /api/mdm/ca/retire",
		"PUT /api/mdm/signing-identity",
		"DELETE /api/mdm/signing-identity",
		"PUT /api/provisioning/settings",
		"POST /api/provisioning/images",
		"PUT /api/provisioning/images/{id}",
		"DELETE /api/provisioning/images/{id}",
		"POST /api/provisioning/images/{id}/files",
	},
	"an account, a team or a role; checkGrantable keeps it within the caller's own rights": {
		"POST /api/admin/users",
		"DELETE /api/admin/users/{id}",
		"POST /api/admin/users/{id}/active",
		"POST /api/admin/users/{id}/admin",
		"POST /api/admin/users/{id}/mfa/reset",
		"POST /api/admin/users/{id}/roles",
		"DELETE /api/admin/users/{id}/roles/{role_id}",
		"POST /api/admin/groups",
		"DELETE /api/admin/groups/{id}",
		"POST /api/admin/groups/{id}/members",
		"DELETE /api/admin/groups/{id}/members/{user_id}",
		"POST /api/admin/groups/{id}/roles",
		"DELETE /api/admin/groups/{id}/roles/{role_id}",
		"POST /api/admin/roles",
		"PUT /api/admin/roles/{id}",
		"DELETE /api/admin/roles/{id}",
	},
	"decides what somebody else asked for, whose own rights are checked": {
		"POST /api/playbook-approvals/{id}",
		"POST /api/jump/grants/{id}/decide",
		"POST /api/jump/grants/{id}/revoke",
		"POST /api/approvals/{id}/decide",
	},
	"checked in its handler against the endpoints it is about": {
		"POST /api/patches/rescan",
		"POST /api/patches/deployments/{id}/release",
		"POST /api/anomalies/ack",
		"POST /api/anomalies/suppressions",
		"DELETE /api/anomalies/suppressions/{id}",
		"DELETE /api/shell/sessions/{id}",
		"PUT /api/compliance/policies/{id}/checks/{check}/correction",
		"DELETE /api/compliance/policies/{id}/checks/{check}/correction",
		"POST /api/compliance/import",
		"POST /api/triage/items/{id}/fix",
		"POST /api/triage/items/{id}/similar",
		"POST /api/anomalies/{id}/triage",
		"POST /api/groups",
		"PUT /api/groups/{id}",
		"DELETE /api/groups/{id}",
		"POST /api/deploy/revisions/{revision}/references",
		"POST /api/evidence/{id}/notes",
		"DELETE /api/evidence/{id}",
		"POST /api/software/{id}/files",
	},
	"triage notes and threat briefings: text about the fleet; automatic patching has its own check": {
		"POST /api/guide/refresh",
		"POST /api/guide/{id}/dismiss",
		"POST /api/guide/{id}/undismiss",
		"POST /api/triage/items",
		"PUT /api/triage/items/{id}",
		"POST /api/triage/items/{id}/notes",
		"POST /api/triage/items/{id}/sync",
		"POST /api/guide/{id}/triage",
		"POST /api/threats",
		"PUT /api/threats/{id}",
		"DELETE /api/threats/{id}",
	},
	"a draft, a template or new content: nothing runs it until somebody with rights over the endpoints does": {
		"POST /api/eun",
		"POST /api/surveys",
		"POST /api/patches/lists",
		"POST /api/certificates/apps/connections",
		"POST /api/deploy/templates",
		"PUT /api/deploy/templates/{id}",
		"DELETE /api/deploy/templates/{id}",
		"POST /api/deploy/packages/{id}/revisions",
		"DELETE /api/deploy/revisions/{revision}",
		"POST /api/deploy/packages/{id}/convert-action",
		"POST /api/software-library/{id}",
		"POST /api/software/adopt",
		"POST /api/enforce/ansible/files",
		"POST /api/deployment-plans",
		"POST /api/mdm/profiles",
		"PUT /api/mdm/profiles/{id}",
		"DELETE /api/mdm/profiles/{id}",
	},
	"refused while anything still uses it": {
		"DELETE /api/deploy/credentials/{id}",
		"DELETE /api/deployment-plans/{id}",
	},
	"about machines that are not endpoints yet": {
		"POST /api/deploy/scan",
		"POST /api/deploy/autoscan",
		"POST /api/deploy/credentials",
		"POST /api/enrollment-tokens",
		"DELETE /api/enrollment-tokens/{id}",
		"POST /api/mdm/enroll-tokens",
		"DELETE /api/mdm/enroll-tokens/{id}",
	},
	"a label, or how lists are kept: changes nothing on an endpoint": {
		"POST /api/asset-attributes/lifecycle-preset",
		"POST /api/asset-attributes",
		"PUT /api/asset-attributes/{id}",
		"PUT /api/discover/devices/{mac}",
		"POST /api/tracked-products",
		"PUT /api/tracked-products/{id}",
		"DELETE /api/tracked-products/{id}",
		"POST /api/selfservice/categories",
		"PUT /api/selfservice/categories/order",
		"PUT /api/selfservice/categories/{id}",
		"DELETE /api/selfservice/categories/{id}",
	},
	"asks the server to fetch or recompute what it shows": {
		"POST /api/software-inventory/refresh",
		"POST /api/risk/intel/refresh",
		"POST /api/risk/scan",
	},
}

// A write route either names the endpoints it acts on or says why it need
// not. One that is in neither list acts on the whole fleet for anybody whose
// role has the permission.
func TestEveryWriteRouteAnswersForManagementRights(t *testing.T) {
	s := &Server{logger: slog.Default()}
	s.routes()
	gated := s.endpointActionRoutes()
	why := map[string]string{}
	for reason, patterns := range ungatedWriteRoutes {
		for _, p := range patterns {
			if why[p] != "" {
				t.Errorf("%s is listed twice", p)
			}
			if _, ok := gated[p]; ok {
				t.Errorf("%s is in endpointActionRoutes: take it off this list", p)
			}
			why[p] = reason
		}
	}
	registered := map[string]bool{}
	for _, e := range s.routeLog.entries {
		registered[e.Pattern] = true
		if method, _, ok := strings.Cut(e.Pattern, " "); ok && (method == "GET" || method == "HEAD") {
			continue
		}
		if _, ok := gated[e.Pattern]; !ok && why[e.Pattern] == "" {
			t.Errorf("%s: add it to endpointActionRoutes, or to ungatedWriteRoutes with the reason a role limited to some computer groups may use it", e.Pattern)
		}
	}
	for p := range why {
		if !registered[p] {
			t.Errorf("%s is not registered (typo or removed route)", p)
		}
	}
}
