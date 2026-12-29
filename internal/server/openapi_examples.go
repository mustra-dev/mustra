package server

// Bodies two routes share: mostly a create and its update. Each of
// those updates replaces the whole record, so the shared body carries
// every field a person sets; pasted into the update, it blanks nothing
// and switches nothing off by surprise.
const (
	// The name is kept on an update: it is the attribute's key.
	assetAttributeExample = `{
		"name": "cost_centre",
		"label": "Cost centre",
		"kind": "select",
		"options": ["Engineering", "Finance", "Sales"],
		"description": "Which budget pays for the endpoint"
	}`

	// Approval "approve": a person confirms a renewal before anything is
	// written on the endpoint, and only then does the reload run.
	managedCertExample = `{
		"agent_id": "agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4",
		"names": ["www.example.com"],
		"cert_path": "/etc/nginx/ssl/www.example.com.crt",
		"key_path": "/etc/nginx/ssl/www.example.com.key",
		"reload_cmd": "systemctl reload nginx",
		"verify_port": 443,
		"ca": "private",
		"renew_days": 30,
		"approval": "approve",
		"enabled": true
	}`

	// A PFX to install (…/managed/{id}/upload) or to read first
	// (…/upload/preview).
	certUploadExample = `{"pfx": "<PFX file, base64>", "pfx_password": "<PFX password>"}`

	clientProfileExample = `{
		"name": "Web servers",
		"description": "Faster reporting for the web tier",
		"priority": 10,
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"settings": {"sensor_interval_seconds": 60, "log_level": "info", "random_delay_seconds": 30, "container_update_checks": "off",
			"sbom_roots": ["/opt", "/srv"], "sbom_exclude": ["/srv/archive"], "sbom_interval_seconds": 604800},
		"upgrade_ring": 2,
		"enabled": true
	}`

	exportConfigExample = `{
		"name": "Vulnerabilities to the SIEM",
		"source": "findings",
		"destination": "webhook",
		"format": "ndjson",
		"target": "https://siem.corp.example.com/ingest/mustra",
		"interval_minutes": 1440,
		"enabled": true
	}`

	contentSetExample = `{
		"name": "Service desk",
		"description": "What the service desk role may use",
		"contents": {
			"sensors": ["installed_apps", "services", "disks"],
			"packages": ["sw-7d3b9f1a5e2c48b6a0d4f8e2c6b1a9d5"],
			"dashboards": ["db-64d2472106baa7637afc9e7b7aec4f73"],
			"questions": ["sq-4739d2a01d7cbf3af69cb575c57fb394"]
		}
	}`

	dashboardAlertExample = `{
		"name": "Critical vulnerabilities on web servers",
		"dashboard_id": "db-64d2472106baa7637afc9e7b7aec4f73",
		"panel_id": "pn-d39dba1141c3f1330c20d7d5f8fe4406",
		"condition": {"op": "nonzero"},
		"severity": "high",
		"enabled": true
	}`

	deploymentTemplateExample = `{
		"name": "Staged install, no reboot",
		"description": "Pilot ring first, reboots suppressed, expires after a day",
		"is_default": false,
		"package_id": "sw-7d3b9f1a5e2c48b6a0d4f8e2c6b1a9d5",
		"operation": "install",
		"plan_id": "plan-aa84f3bbe99040d7d2c10d3c11ab9c32",
		"allow_reboot": false,
		"force_remove": false,
		"expire_seconds": 86400,
		"override_windows": false
	}`

	deploymentPlanExample = `{
		"name": "Pilot, then web servers",
		"kind": "custom",
		"rings": [
			{"name": "Pilot", "group_id": "cgrp-6ea76dc9c2fb40e65159fc3cbda2a266", "min_success": 3, "wait_minutes": 60},
			{"name": "Web servers", "group_id": "cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3", "success_rate": 95}
		]
	}`

	eunMessageExample = `{
		"kind": "notice",
		"name": "Patch window notice",
		"title": "Updates tonight at 22:00 UTC",
		"body": "Your computer installs updates tonight between 22:00 and 23:00 UTC. Save your work before you leave.",
		"deadline_at": "2026-11-03T23:00:00Z",
		"buttons": [{"label": "Got it", "action": "acknowledged", "primary": true}]
	}`

	computerGroupExample = `{
		"name": "Web servers",
		"description": "Linux hosts running nginx",
		"kind": "dynamic",
		"match_mode": "all",
		"rules": [
			{"field": "os", "op": "equals", "value": "linux"},
			{"field": "services.name", "op": "equals", "value": "nginx"}
		]
	}`

	iocExample = `{
		"name": "Dropper from INC-2041",
		"kind": "file_hash",
		"value": "9f2c4e7a1b3d5f8e0a6c2b4d7e9f1a3c5b8d0e2f4a6c9b1d3e5f7a0c2e4b6d8f",
		"severity": "critical",
		"description": "Installer dropped by the phishing mail in INC-2041",
		"source": "INC-2041",
		"enabled": true
	}`

	signalExample = `{
		"name": "Cron or sudoers changed",
		"description": "A scheduled job or sudo rule written outside a change",
		"severity": "warning",
		"expression": "(file.path starts with '/etc/cron' OR file.path starts with '/etc/sudoers') AND file.op != 'remove'",
		"enabled": true
	}`

	integrityLabelExample = `{
		"name": "Package updates in a maintenance window",
		"expected": true,
		"criteria": {"path_prefix": "/usr/", "group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"], "during_maintenance": true},
		"priority": 10,
		"enabled": true
	}`

	integrityMonitorExample = `{
		"name": "Web server configuration",
		"watchlist_id": "wl-8e3b1f7d2a6c49e0b5d1a9f3c7e2b4d6",
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"enabled": true
	}`

	jumpPolicyExample = `{
		"name": "Production servers need approval",
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"require_approval": true,
		"require_reason": true,
		"max_minutes": 60,
		"priority": 10,
		"enabled": true
	}`

	maintenanceWindowExample = `{
		"name": "Web servers weeknight window",
		"description": "Deploys and patching after hours",
		"enabled": true,
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"weekdays": [2, 4],
		"start_time": "22:00",
		"duration_minutes": 240,
		"timezone": "America/New_York",
		"applies_to": ["deploy", "patch"],
		"platform": "linux",
		"recurrence": "weekly",
		"interval": 1,
		"start_date": "2026-11-03",
		"time_base": "zone",
		"observe_dst": true
	}`

	patchPolicyExample = `{
		"name": "Security updates after a week",
		"kind": "allow",
		"description": "Web servers take security updates once the fleet has seen them for seven days",
		"enabled": true,
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"rules": {"severities": ["security"], "os": ["linux"], "min_age_days": 7}
	}`

	// Deploy now and its preview take the same body.
	patchDeployExample = `{"target_agents": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4", "agt-9b1d7e3a5c2f48d0a6e4b8c1f3d5a7e9"], "restart_mode": "none"}`

	// A webhook trigger fires only when its URL is called; its token is
	// returned once, when it is created.
	// One group's temporary folders, weekly.
	yaraScheduleExample = `{"name": "Weekly scan of /tmp on web servers", "paths": ["/tmp"], "rule_ids": ["<rule-id>"], "group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"], "kind": "weekly", "time_of_day": "03:00", "weekday": 0, "time_budget_seconds": 300, "enabled": true}`

	// Saved off: a finding trigger acts on endpoints by itself once enabled.
	playbookFindingTriggerExample = `{"playbook_id": "pb-61a3b2f60a1ace8deee382700533b5a5", "kind": "finding", "enabled": false, "finding_kinds": ["yara"], "severity": "critical", "min_interval_seconds": 3600, "max_endpoints_per_hour": 5}`

	playbookTriggerExample = `{"playbook_id": "pb-61a3b2f60a1ace8deee382700533b5a5", "kind": "webhook", "enabled": true, "min_interval_seconds": 3600}`

	playbookExample = `{
		"name": "Weekly patching for web servers",
		"description": "Apply pending patches without restarting",
		"os": "linux",
		"group_id": "cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3",
		"enabled": true,
		"steps": [{"name": "Apply pending patches", "kind": "patch", "on_failure": "stop"}],
		"schedule_kind": "weekly",
		"time_of_day": "22:00",
		"weekday": 2,
		"wake_minutes": 15
	}`

	reportExample = `{
		"name": "Weekly patch summary",
		"description": "Missing patches across the fleet, for the Monday review",
		"sections": [
			{"title": "Missing patches by severity", "source": "patches", "group_by": "severity"},
			{"title": "Security updates outstanding", "source": "patches", "columns": ["hostname", "patch", "installed", "available"], "limit": 100, "filter_column": "severity", "filter_value": "security"}
		],
		"enabled": true,
		"schedule_kind": "weekly",
		"time_of_day": "07:00",
		"weekday": 1,
		"destination": "webhook",
		"target": "https://hooks.example.com/reports/patching",
		"webhook_style": "slack"
	}`

	revealRuleSetExample = `{
		"name": "PCI-DSS cardholder data",
		"rule_ids": ["rvl-3a7c1e9f5b2d48a6c0e4f8b2d6a1c9e3"],
		"regime": "PCI-DSS",
		"description": "Card numbers at rest on the payment servers",
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"enabled": true
	}`

	roleExample = `{
		"name": "Web server operators",
		"description": "Patch and deploy software on the web servers",
		"permissions": ["patches.manage", "deploy.manage"],
		"computer_group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"content_set_ids": ["cs-6f2b8d4a0c7e41b9a3d5f1c8e2b6a4d0"]
	}`

	patchScheduleExample = `{
		"name": "Weekly patching for web servers",
		"target_agents": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4", "agt-9b1d7e3a5c2f48d0a6e4b8c1f3d5a7e9"],
		"kind": "weekly",
		"time_of_day": "22:00",
		"weekday": 2,
		"wake_minutes": 15,
		"restart_mode": "if_required",
		"restart_warn_minutes": 15
	}`

	scheduleExample = `{
		"name": "Sunday update for web servers",
		"package_id": "sw-7d3b9f1a5e2c48b6a0d4f8e2c6b1a9d5",
		"operation": "update",
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"allow_reboot": false,
		"expire_seconds": 14400,
		"notify_on_finish": true,
		"kind": "weekly",
		"time_of_day": "03:00",
		"weekday": 0,
		"wake_minutes": 15,
		"enabled": true
	}`

	// Saved disabled: a custom sensor has no targeting, so an enabled one
	// starts its command on every endpoint of its platforms at once.
	customSensorExample = `{
		"name": "Time sync service",
		"platforms": {
			"linux": {"output": {"format": "delimited", "delimiter": ","}},
			"windows": {"output": {"format": "json"}}
		},
		"fields": [{"name": "service", "type": "string"}, {"name": "state", "type": "string"}],
		"description": "Whether the clock-sync service is running",
		"commands": {
			"linux": "echo \"systemd-timesyncd,$(systemctl is-active systemd-timesyncd)\"",
			"windows": "[pscustomobject]@{service = 'W32Time'; state = [string](Get-Service W32Time).Status} | ConvertTo-Json"
		},
		"interval_seconds": 3600,
		"timeout_seconds": 30,
		"enabled": false
	}`

	softwarePackageExample = `{
		"name": "jq",
		"kind": "software",
		"version": "1.7.1",
		"description": "Command-line JSON processor",
		"category": "Utilities",
		"commands": {
			"linux": {"install": "apt-get install -y jq", "update": "apt-get install -y --only-upgrade jq"},
			"windows": {"install": "winget install --silent --accept-package-agreements --accept-source-agreements --id jqlang.jq", "update": "winget upgrade --silent --accept-package-agreements --accept-source-agreements --id jqlang.jq"}
		},
		"detect": {"app_name": "jq", "match": "exact"},
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"enabled": true,
		"command_timeout_seconds": 600,
		"expire_seconds": 86400
	}`

	surveyExample = `{
		"name": "Laptop refresh feedback",
		"title": "How is your new laptop?",
		"intro": "Three questions, two minutes. Your answers are anonymous.",
		"questions": [
			{"id": "overall", "kind": "rating", "text": "How happy are you with the new laptop?", "required": true},
			{"id": "speed", "kind": "choice", "text": "Compared with your old one, it is", "options": ["Faster", "About the same", "Slower"], "positive": ["Faster", "About the same"]},
			{"id": "comments", "kind": "text", "text": "Anything we should fix?"}
		],
		"anonymous": true,
		"deadline_at": "2026-11-03T22:00:00Z"
	}`

	trackedProductExample = `{
		"product_key": "example diagram studio",
		"name": "Example Diagram Studio",
		"vendor": "Example Software",
		"executables": ["diagramstudio"],
		"cost_per_seat_cents": 1500,
		"currency": "USD",
		"package_id": "sw-7d3b9f1a5e2c48b6a0d4f8e2c6b1a9d5",
		"notes": "Licensed per seat; renews in March"
	}`

	netSurveyExample = `{
		"name": "Plant floor, line 3",
		"enabled": false,
		"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"],
		"subnets": ["10.40.7.0/24"],
		"allow_off_link": false,
		"protocols": ["snmp", "ipp", "modbus", "enip"],
		"interval_hours": 24,
		"packets_per_second": 20,
		"concurrency": 8,
		"timeout_ms": 1500,
		"budget_seconds": 900,
		"snmp": {
			"version": "3",
			"user": "mustra-survey",
			"security_level": "authPriv",
			"auth_protocol": "SHA256",
			"auth_passphrase": "<SNMPv3 authentication passphrase>",
			"priv_protocol": "AES",
			"priv_passphrase": "<SNMPv3 privacy passphrase>"
		}
	}`

	watchlistExample = `{
		"name": "Web server configuration",
		"description": "nginx and IIS configuration on the web tier",
		"paths": ["/etc/nginx", "C:\\inetpub\\wwwroot\\web.config"],
		"registry_keys": ["HKLM\\SYSTEM\\CurrentControlSet\\Services\\W3SVC"],
		"follow_symlinks": false
	}`
)

// bodyExamples are request bodies to start from, one per route that takes
// a JSON body (but for the server-wide settings the test's noBodyExample
// lists), keyed like routeDocs. The spec gives each as its body's example
// and the API reference's builder fills the body in with it. A test holds
// every example to its route's type and schema: it decodes with no
// unknown field, has every required field, sends nothing the server
// sets, and puts a <placeholder> where a secret goes.
var bodyExamples = map[string]string{
	// action-groups
	"POST /api/ai/connections":       `{"name": "Ollama on the GPU box", "provider": "openai_compatible", "base_url": "https://ollama.example.internal/v1", "model": "llama3.1:70b", "max_tokens": 4096}`,
	"PUT /api/ai/connections/{id}":   `{"name": "Claude", "provider": "anthropic", "model": "claude-sonnet-4-5", "api_key": "<api key>", "max_tokens": 4096}`,
	"POST /api/ai/chat":              `{"messages": [{"role": "user", "content": "Which endpoints in the group Web servers have critical vulnerabilities?"}]}`,
	"PUT /api/ai/conversations/{id}": `{"title": "Critical vulnerabilities on the web servers"}`,
	"POST /api/oauth/authorize":      `{"query": "response_type=code&client_id=https%3A%2F%2Fclient.example%2Foauth%2Fclient.json&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256", "ticket": "<ticket from GET /api/oauth/authorize>", "allow": false, "request": false}`,
	"POST /api/mcp":                  `{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_containers", "arguments": {"update": "update_available", "hostname": "docker-01"}}}`,
	"POST /api/action-groups":        `{"module": "deploy", "group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"], "enabled": true}`,

	// agents
	"POST /api/agents/{id}/apply-patches": `{"override_windows": false, "restart_mode": "none"}`,
	"PUT /api/agents/{id}/attributes": `{
		"attr-3a7c9e1b5d2f48a6c0e4b8d2f6a1c9e3": "jdoe@example.com",
		"attr-5e9c1a7d3b2f46e8a0c4d6b8f2e1a3c7": "Finance"
	}`,
	"POST /api/agents/{id}/kill-process":       `{"pid": 48213, "name": "xmrig"}`,
	"POST /api/agents/{id}/quarantine":         `{"reason": "INC-2041: dropper found by the hunt; isolating while it is investigated", "allow": [{"cidr": "198.51.100.20", "port": 3389, "protocol": "tcp"}]}`,
	"POST /api/agents/{id}/quarantine/release": `{"reason": "INC-2041: reimaged and verified clean"}`,
	"POST /api/quarantine/bulk":                `{"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"], "action": "release", "reason": "INC-2041: contained; releasing the hosts verified clean"}`,
	"POST /api/agents/{id}/reimage":            `{"image_id": "pim-6c1e9a3f7b2d48e5a0c4f8b2d6e1a9c3", "mac": "52:54:00:3a:7c:91", "confirm_hostname": "web-01", "variables": {"hostname": "web-01"}, "restart": true, "keep_place": true}`,
	"POST /api/agents/{id}/managed":            `{"managed": false, "reason": "Decommissioned; replaced by web-02"}`,
	"POST /api/agents/{id}/sensor-interval":    `{"sensor": "processes", "interval_seconds": 300}`,
	"POST /api/wake":                           `{"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"], "relays_per_target": 2, "wait_minutes": 10}`,
	"POST /api/wake/preview":                   `{"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"]}`,
	"POST /api/evidence/{id}/notes":            `{"note": "INC-2041: pool address found at offset 0x1f40; handed to the network team."}`,
	"POST /api/evidence/bulk":                  `{"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"], "collect": {"kind": "triage", "reason": "INC-2041: first look at the affected host", "max_mb": 256, "days": 1}}`,
	"POST /api/agents/{id}/evidence":           `{"kind": "files", "paths": ["/etc/hosts"], "reason": "INC-2041: confirm the hosts file was not altered", "max_mb": 16}`,

	// anomalies
	"POST /api/anomalies/ack": `{"ids": ["anom-1d8b3f5a7c9e42b6a4d0e2f8c6b1a3e5"], "note": "Known: the new agent's first full scan; check again tomorrow"}`,
	"POST /api/anomalies/suppressions": `{
		"metric": "processes",
		"group_id": "cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3",
		"reason": "Nightly batch jobs fork hundreds of workers during the migration",
		"days": 7
	}`,

	// provisioning
	"POST /api/provisioning/images": `{
		"name": "Ubuntu 24.04 server",
		"family": "ubuntu",
		"assets": {
			"kernel": {"url": "http://mirror.example.com/ubuntu/24.04/casper/vmlinuz"},
			"initrd": {"url": "http://mirror.example.com/ubuntu/24.04/casper/initrd"}
		},
		"install_source": "http://mirror.example.com/ubuntu/24.04/ubuntu-24.04.1-live-server-amd64.iso",
		"admin_password": "<administrator password>",
		"defaults": {"locale": "en_US.UTF-8", "timezone": "Etc/UTC", "admin_user": "localadmin"}
	}`,
	"PUT /api/provisioning/images/{id}": `{
		"name": "Ubuntu 24.04 server",
		"family": "ubuntu",
		"assets": {
			"kernel": {"url": "http://mirror.example.com/ubuntu/24.04/casper/vmlinuz"},
			"initrd": {"url": "http://mirror.example.com/ubuntu/24.04/casper/initrd"}
		},
		"install_source": "http://mirror.example.com/ubuntu/24.04/ubuntu-24.04.1-live-server-amd64.iso",
		"kernel_args": "console=ttyS0",
		"defaults": {"locale": "en_US.UTF-8", "timezone": "Europe/Berlin", "admin_user": "localadmin"}
	}`,
	"POST /api/provisioning/machines":          `{"mac": "52:54:00:9e:41:07", "name": "lab-07", "image_id": "pim-6c1e9a3f7b2d48e5a0c4f8b2d6e1a9c3", "variables": {"hostname": "lab-07", "disk": "/dev/sda"}}`,
	"PUT /api/provisioning/machines/{id}":      `{"mac": "52:54:00:9e:41:07", "name": "lab-07", "image_id": "pim-6c1e9a3f7b2d48e5a0c4f8b2d6e1a9c3", "variables": {"hostname": "lab-07", "disk": "/dev/nvme0n1"}}`,
	"POST /api/provisioning/machines/{id}/arm": `{"install_next_boot": false}`,

	// approval-policies
	"POST /api/approval-policies": `{
		"name": "Approve deployments to 25 or more web servers",
		"module": "deploy",
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"min_devices": 25
	}`,
	"PUT /api/approval-policies/{id}": `{
		"name": "Approve deployments to 25 or more web servers",
		"module": "deploy",
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"min_devices": 25,
		"enabled": true
	}`,

	// approvals
	"POST /api/approvals/{id}/decide": `{"decision": "approve", "note": "Matches change ticket CHG-1187"}`,

	// asset-attributes
	"POST /api/asset-attributes":     assetAttributeExample,
	"PUT /api/asset-attributes/{id}": assetAttributeExample,

	// backups
	"POST /api/backups": `{"note": "Before upgrading the server", "include_package_files": false, "include_evidence": false}`,

	// catalog
	"POST /api/catalog/requests/{id}/decide": `{"status": "approved"}`,

	// certificates
	"POST /api/certificates/apps/connections": `{
		"kind": "entra",
		"name": "Entra ID production",
		"config": {"tenant_id": "8d3f1a6e-4b2c-4e7a-9f05-c1d8e2b7a4f3", "client_id": "5b9e2c7a-1d4f-4a8e-b6c3-0f7d2e9a1b5c"},
		"secret": "<client secret>"
	}`,
	"PUT /api/certificates/apps/connections/{id}": `{
		"name": "Entra ID production",
		"config": {"tenant_id": "8d3f1a6e-4b2c-4e7a-9f05-c1d8e2b7a4f3", "client_id": "5b9e2c7a-1d4f-4a8e-b6c3-0f7d2e9a1b5c"}
	}`,
	"POST /api/certificates/apps/credentials": `{
		"cred_type": "client_secret",
		"app_name": "Payroll SSO",
		"display_name": "Client secret of the Payroll app registration",
		"expires_at": "2027-03-31T00:00:00Z",
		"renew_days": 30,
		"mode": "remind"
	}`,
	"PUT /api/certificates/apps/credentials/{id}": `{
		"display_name": "Client secret of the Payroll app registration",
		"expires_at": "2027-03-31T00:00:00Z",
		"rotate_days": 0,
		"renew_days": 30,
		"mode": "remind",
		"grace_days": 7
	}`,
	"POST /api/certificates/issued/{id}/revoke":  `{"reason": "superseded", "replace": true}`,
	"POST /api/certificates/managed":             managedCertExample,
	"PUT /api/certificates/managed/{id}":         managedCertExample,
	"POST /api/certificates/managed/{id}/upload": certUploadExample,
	"POST /api/certificates/trust/{id}":          `{"mode": "off"}`,
	"POST /api/certificates/upload/preview":      certUploadExample,

	// clients
	"POST /api/clients/profiles":     clientProfileExample,
	"PUT /api/clients/profiles/{id}": clientProfileExample,

	// compliance
	// Names a benchmark and check in the path, so nothing changes until both
	// are filled in.
	"PUT /api/compliance/policies/{id}/checks/{check}/correction": `{
		"condition": "all",
		"rules": ["f:/etc/ssh/sshd_config -> r:^\\s*PermitRootLogin\\s+no"],
		"reason": "The benchmark reads a file this distribution does not have."
	}`,
	"POST /api/compliance/exceptions": `{
		"title": "Ensure separate partition exists for /var/log",
		"reason": "Needs a reinstall; planned with the hardware refresh in CHG-1187",
		"group_id": "cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3",
		"policy_id": "imported-cis-ubuntu-24-04-lts-benchmark-v1-0-0",
		"expires": "2027-03-31"
	}`,
	"POST /api/compliance/scan": `{"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"]}`,
	// sbom: rescanning reads manifests on disk and runs nothing.
	"POST /api/sbom/scan": `{"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"]}`,

	// containers
	"POST /api/containers/registries": `{"host": "registry.example.com:5000", "sign_in_host": "gitlab.example.com", "username": "mustra-reader", "secret": "<read-only token>"}`,

	// connect
	"POST /api/connect/exports":     exportConfigExample,
	"PUT /api/connect/exports/{id}": exportConfigExample,

	// content-sets
	"POST /api/content-sets":     contentSetExample,
	"PUT /api/content-sets/{id}": contentSetExample,

	// dashboard-alerts
	"POST /api/dashboard-alerts":     dashboardAlertExample,
	"PUT /api/dashboard-alerts/{id}": dashboardAlertExample,

	// dashboards
	"POST /api/dashboards": `{
		"name": "Web tier posture",
		"description": "Platforms and open vulnerabilities on the web servers",
		"shared": true,
		"panels": [
			{"title": "Web servers by platform", "source": "endpoints", "group_by": "platform", "chart": "donut", "group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"]},
			{"title": "Critical vulnerabilities", "source": "findings", "filter_column": "severity", "filter_value": "critical", "chart": "number", "group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"], "highlight": {"op": "nonzero"}}
		]
	}`,
	"POST /api/dashboards/preview": `{
		"title": "Web servers by platform",
		"source": "endpoints",
		"group_by": "platform",
		"chart": "donut",
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"]
	}`,
	// The panels keep their ids: a panel saved without one gets a new id,
	// which detaches its alerts and history.
	"PUT /api/dashboards/{id}": `{
		"name": "Web tier posture",
		"description": "Platforms and open vulnerabilities on the web servers",
		"shared": true,
		"panels": [
			{"id": "pn-ff888df99f1c427a9cfa7bd1fde8e70f", "title": "Web servers by platform", "source": "endpoints", "group_by": "platform", "chart": "donut", "group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"]},
			{"id": "pn-d39dba1141c3f1330c20d7d5f8fe4406", "title": "Critical vulnerabilities", "source": "findings", "filter_column": "severity", "filter_value": "critical", "chart": "number", "group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"], "highlight": {"op": "nonzero"}}
		]
	}`,

	// deploy
	"POST /api/deploy/credentials":       `{"name": "Linux deploy key", "username": "mustra-deploy", "auth_type": "private_key", "secret": "<PEM private key>"}`,
	"POST /api/deploy/jobs/{job}/cancel": `{"force": false}`,
	// Every detail is sent: one left out is cleared, not kept.
	"PUT /api/deploy/packages/{id}": `{
		"name": "Log shipper",
		"vendor": "Example Corp",
		"description": "Forwards nginx and system logs to the central collector",
		"category": "Monitoring",
		"category_ids": ["sscat-utilities"],
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"self_service": false,
		"allow_requests": false,
		"self_service_revision": "",
		"self_service_follow_latest": false,
		"enabled": true,
		"expire_seconds": 86400
	}`,
	"POST /api/deploy/packages/{id}/import": `{
		"url": "https://downloads.example.com/log-shipper/log-shipper_2.4.1_amd64.deb",
		"name": "log-shipper_2.4.1_amd64.deb",
		"sha256": "1e6bd13666a86b48563bb9db9643994c965b748ba927eb3339b051d011c24367"
	}`,
	// A draft of an action package, whose one step only reads. The name
	// counts only when the path's id is "new", which creates the package;
	// an existing package must be an action package too, since a revision
	// cannot change its kind.
	"POST /api/deploy/packages/{id}/revisions": `{
		"name": "Nginx status",
		"label": "1.0.0",
		"definition": {
			"kind": "action",
			"version": 2,
			"variants": [{
				"id": "linux",
				"os": "linux",
				"version": "1.0.0",
				"actions": {"run": {"require_files": false, "steps": [{"id": "status", "name": "Show nginx status", "script": {"language": "shell", "source": "systemctl status nginx --no-pager"}}]}}
			}]
		}
	}`,
	"POST /api/deploy/preview": `{"package_id": "sw-7d3b9f1a5e2c48b6a0d4f8e2c6b1a9d5", "operation": "install", "group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"]}`,
	"POST /api/deploy/push": `{
		"target": "192.0.2.23",
		"credential_id": "cred-ec987fc368dc0f4a5cc17d6a3bbfd96b",
		"hostname": "web-03.corp.example.com",
		"site": "hq"
	}`,
	"POST /api/deploy/revisions/{revision}/publish": `{"retire_previous": true}`,
	"POST /api/deploy/revisions/{revision}/references": `{
		"replacement": "rev-8c59c2e37d2fd48f5fd97dc1900ce3dc",
		"references": {
			"schedule:sch-eaca5eca33f5a9e8420c80fc77001e80": "2974153195a89e3370d6fb882a7fe1109ef8a4028507a61772e66de7cc902aac",
			"playbook:pb-a2ee726f006fe7786489587cb1760e68:0": "155d3efdbeebf718758259142d5b88d1a22787cc6280079ce8ca1dd3319024f0"
		}
	}`,
	"POST /api/deploy/revisions/{revision}/retire": `{"entire_package": false, "note": "Superseded by 2.4.1"}`,
	"POST /api/deploy/run": `{
		"package_id": "sw-7d3b9f1a5e2c48b6a0d4f8e2c6b1a9d5",
		"operation": "install",
		"plan_id": "plan-aa84f3bbe99040d7d2c10d3c11ab9c32",
		"expire_seconds": 86400,
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"notify_on_finish": true
	}`,
	"POST /api/deploy/scan":          `{"cidr": "192.0.2.0/24"}`,
	"POST /api/deploy/templates":     deploymentTemplateExample,
	"PUT /api/deploy/templates/{id}": deploymentTemplateExample,
	// A draft is tested on exactly one endpoint, named.
	"POST /api/deploy/test": `{
		"package_id": "sw-7d3b9f1a5e2c48b6a0d4f8e2c6b1a9d5",
		"operation": "install",
		"revision_id": "rev-4d8381cf716ba31cc205ee77a6f67eb1",
		"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"]
	}`,

	// deployment-plans
	"POST /api/deployment-plans":     deploymentPlanExample,
	"PUT /api/deployment-plans/{id}": deploymentPlanExample,

	// device-replacements
	// The old laptop by hostname, its replacement by agent ID, leaving one
	// matched package out and carrying over the owner and location; the
	// report goes to the request item.
	"POST /api/device-replacements": `{
		"old_hostname": "FIN-LT-0087",
		"new_agent_id": "agt-9b1d7e3a5c2f48d0a6e4b8c1f3d5a7e9",
		"ticket": "RITM0012345",
		"exclude_package_ids": ["sw-5a9c2e7f1b4d48a6c0e3f9b2d7a1c5e8"],
		"carry_attributes": true
	}`,
	"POST /api/device-replacements/preview": `{"old_serial": "PF2RX8KD", "new_serial": "PF4KX2QZ"}`,

	// directory
	"POST /api/directory/test": `{
		"url": "ldap://dc01.corp.example.com",
		"bind_dn": "CN=svc-mustra,OU=Service Accounts,DC=corp,DC=example,DC=com",
		"bind_password": "<bind account password>",
		"base_dn": "DC=corp,DC=example,DC=com",
		"starttls": true
	}`,

	// discover
	"PUT /api/discover/devices/{mac}": `{"label": "Lobby printer", "ignored": false}`,
	// A survey saved disabled, so the example sends nothing until someone
	// enables it: one endpoint, the subnet it sits on, read-only protocols.
	"POST /api/discover/surveys":     netSurveyExample,
	"PUT /api/discover/surveys/{id}": netSurveyExample,

	// enforce
	"POST /api/enforce/compile": `{
		"kind": "defender",
		"config": {
			"realtime": true,
			"cloud_level": "advanced",
			"pua": "block",
			"signature_max_age_hours": 48,
			"daily_quick_scan": true,
			"check_tamper_protection": true
		}
	}`,
	// A new report-mode policy for one group, from one CIS check; the
	// fix runs only once somebody switches the policy to enforce.
	"POST /api/enforce/from-checks": `{
		"name": "CIS Debian 12 on web servers",
		"description": "Failing CIS checks, held from Comply",
		"group_id": "cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3",
		"checks": [
			{
				"benchmark_id": "imported-cis-debian-12",
				"check_id": "35600",
				"remediate_linux": "sed -i 's/^\\s*#\\?\\s*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl reload ssh"
			}
		]
	}`,
	"POST /api/enforce/from-checks/preview": `{
		"checks": [
			{"benchmark_id": "imported-cis-debian-12", "check_id": "35600"},
			{"benchmark_id": "imported-cis-debian-12", "check_id": "35500"}
		]
	}`,
	"POST /api/enforce/policies": `{
		"name": "Time sync on web servers",
		"description": "chronyd keeps the clock right on every web server",
		"os": "linux",
		"group_id": "cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3",
		"mode": "report",
		"enabled": true,
		"settings": [
			{
				"name": "chronyd is running",
				"severity": "medium",
				"rules": ["p:chronyd"],
				"remediate_linux": "systemctl start chronyd"
			}
		]
	}`,
	"PUT /api/enforce/policies/{id}": `{
		"name": "Time sync on web servers",
		"description": "chronyd keeps the clock right on every web server",
		"os": "linux",
		"group_id": "cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3",
		"mode": "report",
		"enabled": true,
		"settings": [
			{
				"id": "set-6b1e9d3a7c2f48e5a0d4b8c2f6e1a9d3",
				"name": "chronyd is running",
				"severity": "medium",
				"rules": ["p:chronyd"],
				"remediate_linux": "systemctl start chronyd"
			}
		]
	}`,
	"POST /api/enforce/policies/{id}/run": `{"dry_run": true}`,
	// Through the group rings of the deployment plan example: the pilot
	// group enforces first.
	"POST /api/enforce/policies/{id}/rollout": `{"plan_id": "plan-aa84f3bbe99040d7d2c10d3c11ab9c32"}`,

	// mdm: an enrollment link for ten Macs, a device-information query of
	// one Mac, and a library profile.
	"POST /api/mdm/enroll-tokens":         `{"label": "Finance laptops", "max_uses": 10, "ttl_hours": 72}`,
	"POST /api/mdm/devices/{id}/commands": `{"request_type": "DeviceInformation"}`,
	"POST /api/mdm/commands":              `{"request_type": "ProfileList", "udids": ["6D1A9C3E-2F4B-5A7D-8E0C-1B3D5F7A9C2E", "0A2B4C6D-8E1F-5A3B-9C5D-7E9F1A3B5C7D"]}`,
	"POST /api/mdm/os-updates": `{"action": "set_deadline", "udids": ["6D1A9C3E-2F4B-5A7D-8E0C-1B3D5F7A9C2E", "0A2B4C6D-8E1F-5A3B-9C5D-7E9F1A3B5C7D"],
		"update": {"target_version": "27.1", "deadline": "2027-01-15T18:00:00"}}`,
	"POST /api/mdm/os-updates/preview": `{"action": "set_deadline", "group_id": "grp-4b7d1f9a2c3e",
		"update": {"target_version": "27.1", "deadline": "2027-01-15T18:00:00"}}`,
	// Saved paused: sent as written it sets no deadline.
	"POST /api/mdm/update-policies": `{"name": "Office Macs", "group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"], "days": 14, "time_of_day": "18:00", "weekdays": [1, 2, 3, 4],
		"details_url": "https://intranet.example.com/macos-updates"}`,
	"POST /api/mdm/update-policies/preview": `{"name": "Office Macs", "group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"], "days": 14, "time_of_day": "18:00", "weekdays": [1, 2, 3, 4],
		"details_url": "https://intranet.example.com/macos-updates"}`,
	"PUT /api/mdm/update-policies/{id}": `{"name": "Office Macs", "group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"], "days": 14, "time_of_day": "18:00", "weekdays": [1, 2, 3, 4],
		"details_url": "https://intranet.example.com/macos-updates"}`,
	"PUT /api/mdm/devices/{id}/os-update": `{"target_version": "27.1", "deadline": "2027-01-15T18:00:00", "details_url": "https://intranet.example.com/macos-27-1"}`,
	"PUT /api/mdm/profiles/{id}":          `{"name": "Screen saver after 10 minutes", "content": "<.mobileconfig file, base64>"}`,
	"POST /api/mdm/profiles":              `{"name": "Screen saver after 5 minutes", "content": "<.mobileconfig file, base64>"}`,

	// enrollment-tokens
	"POST /api/enrollment-tokens": `{"label": "Web servers, rack B", "site": "dc-east", "max_uses": 10, "expires_hours": 24}`,

	// eun
	"POST /api/eun":           eunMessageExample,
	"PUT /api/eun/{id}":       eunMessageExample,
	"POST /api/eun/{id}/send": `{"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4", "agt-9b1d7e3a5c2f48d0a6e4b8c1f3d5a7e9"]}`,

	// groups
	"POST /api/admin/groups":              `{"display_name": "Helpdesk"}`,
	"POST /api/admin/groups/{id}/members": `{"user_id": "usr-2e6a0c4f8b1d47e3a9c5f1b7d3e0a8c6"}`,
	"POST /api/admin/groups/{id}/roles":   `{"role_id": "role-user"}`,
	"POST /api/groups":                    computerGroupExample,
	"POST /api/groups/preview": `{
		"match_mode": "all",
		"rules": [
			{"field": "os", "op": "equals", "value": "linux"},
			{"field": "services.name", "op": "equals", "value": "nginx"}
		]
	}`,
	"PUT /api/groups/{id}": computerGroupExample,

	// hunt
	"POST /api/hunt/findings/{id}/ack":        `{"acknowledged": true}`,
	"POST /api/hunt/iocs":                     iocExample,
	"PUT /api/hunt/iocs/{id}":                 iocExample,
	"POST /api/hunt/signal-findings/{id}/ack": `{"acknowledged": true}`,
	"POST /api/hunt/signals":                  signalExample,
	"POST /api/hunt/signals/test":             `{"expression": "(file.path starts with '/etc/cron' OR file.path starts with '/etc/sudoers') AND file.op != 'remove'"}`,
	"PUT /api/hunt/signals/{id}":              signalExample,
	"POST /api/hunt/rules/validate":           `{"kind": "yara", "text": "rule EICAR_Test_File : test {\n  meta:\n    severity = \"critical\"\n  strings:\n    $s = \"EICAR-STANDARD-ANTIVIRUS-TEST-FILE\"\n  condition:\n    $s and filesize < 256\n}"}`,
	"POST /api/hunt/rules/import":             `{"kind": "yara", "text": "rule EICAR_Test_File : test {\n  meta:\n    severity = \"critical\"\n  strings:\n    $s = \"EICAR-STANDARD-ANTIVIRUS-TEST-FILE\"\n  condition:\n    $s and filesize < 256\n}", "enabled": true, "scan_on_change": false, "skip_invalid": false}`,
	"POST /api/hunt/rules/test":               `{"kind": "sigma", "text": "title: Test command line\nlogsource:\n  category: process_creation\n  product: linux\ndetection:\n  selection:\n    CommandLine|contains: 'mustra-sigma-test'\n  condition: selection\nlevel: high", "event": {"Image": "/usr/bin/echo", "CommandLine": "echo mustra-sigma-test"}, "recent": true}`,
	"PUT /api/hunt/rules/{id}":                `{"source": "rule EICAR_Test_File : test {\n  strings:\n    $s = \"EICAR-STANDARD-ANTIVIRUS-TEST-FILE\"\n  condition:\n    $s and filesize < 256\n}", "severity": "critical", "tags": ["test"], "description": "The EICAR antivirus test string", "enabled": true, "scan_on_change": false}`,
	"POST /api/hunt/rules/scan":               `{"agent_ids": ["<agent-id>"], "paths": ["/tmp/mustra-yara-test"], "rule_ids": ["<rule-id>"], "time_budget_seconds": 60}`,
	"POST /api/hunt/rules/scan-memory":        `{"agent_ids": ["<agent-id>"], "processes": ["mustra-yara-test*"], "rule_ids": ["<rule-id>"], "time_budget_seconds": 60, "reason": "INC-1042: is the loader still running?"}`,
	"POST /api/hunt/rule-schedules":           yaraScheduleExample,
	"PUT /api/hunt/rule-schedules/{id}":       yaraScheduleExample,
	"POST /api/hunt/rule-findings/{id}/ack":   `{"acknowledged": true}`,

	// integrations
	"POST /api/admin/mail-test":                      `{"to": "you@example.com"}`,
	"PUT /api/admin/email-templates/{kind}":          `{"subject": "[{{.Vars.company}}] {{.Title}}", "text": "{{.Body}}\n\n{{template \"signature\" .}}", "html": ""}`,
	"POST /api/admin/email-templates/{kind}/preview": `{"subject": "[{{.Vars.company}}] {{.Title}}", "text": "{{.Body}}", "html": ""}`,
	"POST /api/admin/email-templates/{kind}/test":    `{"to": "you@example.com", "subject": "[{{.Vars.company}}] {{.Title}}", "text": "{{.Body}}", "html": ""}`,
	"PUT /api/admin/email-shared":                    `{"vars": {"company": "Example Ltd"}, "macros": "{{define \"signature\"}}The {{.Vars.company}} IT team{{end}}"}`,
	"POST /api/admin/integrations": `{
		"kind": "webhook",
		"name": "SOC webhook",
		"enabled": true,
		"config": {"url": "https://hooks.example.com/mustra"},
		"events": ["alert", "audit"],
		"min_severity": "warning"
	}`,
	"PUT /api/admin/integrations/{id}": `{
		"kind": "webhook",
		"name": "SOC webhook",
		"enabled": true,
		"config": {"url": "https://hooks.example.com/mustra"},
		"events": ["alert", "audit"],
		"min_severity": "warning"
	}`,

	// integrity
	"POST /api/integrity/labels":       integrityLabelExample,
	"POST /api/integrity/labels/test":  `{"criteria": {"path_prefix": "/usr/", "group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"], "during_maintenance": true}}`,
	"PUT /api/integrity/labels/{id}":   integrityLabelExample,
	"POST /api/integrity/monitors":     integrityMonitorExample,
	"PUT /api/integrity/monitors/{id}": integrityMonitorExample,

	// interact
	"POST /api/interact/ask": `{
		"get": ["platform_version"],
		"where": [{"field": "os", "op": "equals", "value": "linux"}, {"field": "services.name", "op": "equals", "value": "nginx"}],
		"match_all": true
	}`,
	"POST /api/interact/saved": `{
		"name": "Web servers by OS version",
		"description": "Linux endpoints running nginx, counted by OS version",
		"get": ["platform_version"],
		"where": [{"field": "os", "op": "equals", "value": "linux"}, {"field": "services.name", "op": "equals", "value": "nginx"}],
		"match_all": true
	}`,

	// jump
	"POST /api/jump/grants/{id}/decide": `{"decision": "approve", "note": "Approved for INC-2041", "minutes": 30}`,
	"POST /api/jump/policies":           jumpPolicyExample,
	"PUT /api/jump/policies/{id}":       jumpPolicyExample,
	"POST /api/jump/requests":           `{"agent_id": "agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4", "reason": "Investigating high CPU on INC-2041"}`,

	// maintenance-windows
	"POST /api/maintenance-windows":       maintenanceWindowExample,
	"POST /api/maintenance-windows/check": `{"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4", "agt-9b1d7e3a5c2f48d0a6e4b8c1f3d5a7e9"], "kind": "patch"}`,
	"PUT /api/maintenance-windows/{id}":   maintenanceWindowExample,

	// oidc-providers
	// Created disabled: its sign-in button appears only once it is enabled
	// (…/{id}/enabled), after the secret and URLs are real.
	"POST /api/admin/oidc-providers": `{
		"id": "corp-sso",
		"label": "Sign in with Corp SSO",
		"kind": "keycloak",
		"issuer_url": "https://sso.corp.example.com/realms/corp",
		"client_id": "mustra",
		"client_secret": "<client secret>",
		"redirect_url": "https://mustra.corp.example.com/auth/callback/corp-sso",
		"enabled": false,
		"sort_order": 10
	}`,
	// The id is the path's, and a secret left out keeps the stored one.
	"PUT /api/admin/oidc-providers/{id}": `{
		"label": "Sign in with Corp SSO",
		"kind": "keycloak",
		"issuer_url": "https://sso.corp.example.com/realms/corp",
		"client_id": "mustra",
		"redirect_url": "https://mustra.corp.example.com/auth/callback/corp-sso",
		"enabled": true,
		"sort_order": 10
	}`,
	"POST /api/admin/oidc-providers/{id}/enabled": `{"enabled": true}`,

	// patch-policies
	// A Proxmox Backup Server read with a read-only API token, its
	// self-signed certificate pinned. The secret is a placeholder.
	"POST /api/backup-sources": `{
		"kind": "pbs",
		"name": "Backup server",
		"url": "https://pbs.corp.example.com:8007",
		"token_id": "mustra@pbs!status",
		"secret": "<token secret>",
		"fingerprint": "24:c9:ca:cb:c2:11:c8:77:2d:bb:a0:28:9d:47:a1:b2:c3:d4:e5:f6:07:18:29:3a:4b:5c:6d:7e:8f:90:12:34"
	}`,
	// Renamed; the secret stays as stored because the URL, token and
	// fingerprint do not change.
	"PUT /api/backup-sources/{id}": `{
		"name": "Backup server (local)",
		"url": "https://pbs.corp.example.com:8007",
		"token_id": "mustra@pbs!status",
		"fingerprint": "24:c9:ca:cb:c2:11:c8:77:2d:bb:a0:28:9d:47:a1:b2:c3:d4:e5:f6:07:18:29:3a:4b:5c:6d:7e:8f:90:12:34"
	}`,
	// A briefing written for two CVEs: how to find PHP on an endpoint and
	// a question to hunt with.
	"POST /api/threats":        threatBriefBodyExample,
	"PUT /api/threats/{id}":    threatBriefBodyExample,
	"POST /api/patch-policies": patchPolicyExample,
	// Imported paused, so nothing changes until someone enables it. A
	// group named here that this mustra lacks refuses the whole import.
	"POST /api/patch-policies/import": `{
		"patch_lists": [{
			"name": "Hold kernel updates",
			"kind": "block",
			"description": "Keep kernel updates back on the web servers",
			"enabled": false,
			"groups": ["Web servers"],
			"rules": {"os": ["linux"], "name_patterns": ["linux-image-*"]}
		}]
	}`,
	"PUT /api/patch-policies/{id}": patchPolicyExample,

	// patches
	"POST /api/patches/deploy":           patchDeployExample,
	"POST /api/patches/deploy/preview":   patchDeployExample,
	"POST /api/patches/list-assignments": `{"patch_list_id": "plist-3a7e1c9b5d2f48a6b0e4c8d2f6a1b3e5", "target_agent": "agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"}`,
	"POST /api/patches/probes": `{
		"name": "Wiki answers",
		"kind": "http",
		"target": "http://localhost:8080/health",
		"expect_status": 200,
		"expect_text": "ok",
		"group_ids": ["<group-id>"]
	}`,
	"PUT /api/patches/probes/{id}": `{
		"name": "Wiki answers",
		"kind": "http",
		"target": "http://localhost:8080/health",
		"expect_status": 200,
		"expect_text": "ok",
		"group_ids": ["<group-id>"]
	}`,
	"POST /api/patches/lists": `{
		"name": "Debian internal mirror",
		"os_family": "apt",
		"repos": "deb https://mirror.corp.example.com/debian bookworm main\ndeb https://mirror.corp.example.com/debian-security bookworm-security main",
		"description": "Scan and patch from the internal mirror only"
	}`,
	"POST /api/patches/rescan":                 `{"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4", "agt-9b1d7e3a5c2f48d0a6e4b8c1f3d5a7e9"]}`,
	"POST /api/patches/schedules":              patchScheduleExample,
	"PUT /api/patches/schedules/{id}":          patchScheduleExample,
	"POST /api/patches/schedules/{id}/enabled": `{"enabled": false}`,

	// playbook-approvals
	"POST /api/playbook-approvals/{id}": `{"approve": true, "note": "Canary endpoints are healthy; continue the rollout"}`,

	// playbook-triggers
	"POST /api/playbook-triggers":     playbookTriggerExample,
	"PUT /api/playbook-triggers/{id}": playbookFindingTriggerExample,

	// playbooks
	"POST /api/playbooks":     playbookExample,
	"PUT /api/playbooks/{id}": playbookExample,
	// One endpoint among those the playbook targets; it never adds one.
	"POST /api/playbooks/{id}/run": `{"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"]}`,

	// remediations: imports the service-restart fix as a playbook aimed at
	// one group. Importing deploys nothing.
	"POST /api/remediations/{id}/import": `{"group_id": "cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3", "params": {"service": "Spooler"}}`,

	// query
	"POST /api/query": `{"kind": "services", "agent_id": "agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"}`,

	// remote
	"POST /api/remote/sessions": `{"agent_id": "agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4", "protocol": "ssh", "reason": "Investigating high CPU on INC-2041"}`,

	// reports
	"POST /api/reports":     reportExample,
	"PUT /api/reports/{id}": reportExample,

	// reveal
	"POST /api/agents/{id}/reveal/files": `{
		"action": "notify",
		"path": "/srv/finance/exports/settlements-2026-09.csv",
		"sha256": "3f0a9c5e7b1d2846a0c4e8f2b6d9a1c37e5b0d4f8a2c6e1b9d3f7a5c0e4b8d26",
		"title": "A file on this computer holds card numbers",
		"message": "Please move /srv/finance/exports/settlements-2026-09.csv to the finance share, or delete it if you no longer need it."
	}`,
	"PUT /api/agents/{id}/reveal/label": `{
		"path": "/srv/finance/exports/settlements-2026-09.csv",
		"sha256": "3f0a9c5e7b1d2846a0c4e8f2b6d9a1c37e5b0d4f8a2c6e1b9d3f7a5c0e4b8d26",
		"label": "accepted",
		"note": "Needed until the audit ends"
	}`,
	"POST /api/reveal/rule-sets":     revealRuleSetExample,
	"PUT /api/reveal/rule-sets/{id}": revealRuleSetExample,
	"POST /api/reveal/rules": `{
		"name": "Payment cards on finance shares",
		"description": "Card numbers in exports on the finance file servers",
		"enabled": true,
		"group_ids": ["cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"],
		"roots": {"linux": ["/srv/finance"], "windows": ["D:\\Finance"]},
		"exclude": ["archive"],
		"extensions": ["csv", "txt"],
		"modified_within_days": 90,
		"pattern_ids": ["credit_card"],
		"custom_patterns": [{"id": "custom-expiry", "name": "Expiry date", "regex": "\\b(0[1-9]|1[0-2])/[0-9]{2}\\b"}],
		"pattern_groups": [{"patterns": ["credit_card", "custom-expiry"], "within": 120}],
		"min_matches": 3,
		"interval_hours": 24,
		"snippets": false
	}`,
	"POST /api/reveal/rules/{id}/run": `{"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"], "full": false}`,
	"POST /api/reveal/search": `{
		"query": "syslog-old.corp.example.com",
		"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"],
		"roots": ["/etc"],
		"extensions": ["conf"],
		"max_size_mb": 1
	}`,

	// risk
	"POST /api/risk/criticality": `{"level": "critical", "agent_id": "agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4"}`,

	// roles
	"POST /api/admin/roles":     roleExample,
	"PUT /api/admin/roles/{id}": roleExample,

	// schedules
	"POST /api/schedules":     scheduleExample,
	"PUT /api/schedules/{id}": scheduleExample,

	// selfservice
	// A new category goes to the end of the list; no package is filed
	// under it until one is, so endpoints see no change.
	"POST /api/selfservice/categories":     `{"name": "Design tools", "icon": "layers"}`,
	"PUT /api/selfservice/categories/{id}": `{"name": "Design and media", "icon": "layers"}`,

	// sensors
	"POST /api/sensors/custom": customSensorExample,
	"POST /api/sensors/custom/complete": `{
		"platform": "linux",
		"session": "9c2e4f1a-3b7d5e08-c6a1f3d9-2e8b4c70",
		"language": "shell",
		"script": "systemctl is-act",
		"position": {"line": 0, "character": 16}
	}`,
	"POST /api/sensors/custom/parse": `{
		"raw": "systemd-timesyncd,active\n",
		"output": {"format": "delimited", "delimiter": ","},
		"fields": [{"name": "service", "type": "string"}, {"name": "state", "type": "string"}]
	}`,
	"POST /api/sensors/custom/test": `{
		"agent_id": "agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4",
		"sensor": {
			"platforms": {"linux": {"output": {"format": "delimited", "delimiter": ","}}},
			"fields": [{"name": "service", "type": "string"}, {"name": "state", "type": "string"}],
			"name": "Time sync service",
			"commands": {"linux": "echo \"systemd-timesyncd,$(systemctl is-active systemd-timesyncd)\""},
			"timeout_seconds": 30
		}
	}`,
	"POST /api/sensors/custom/validate": `{
		"commands": {"linux": "echo \"systemd-timesyncd,$(systemctl is-active systemd-timesyncd)\""},
		"platforms": {"linux": {"language": "shell", "output": {"format": "delimited", "delimiter": ","}}}
	}`,
	"PUT /api/sensors/custom/{id}": customSensorExample,

	// shell
	"POST /api/shell/sessions":           `{"agent_id": "agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4", "reason": "Collect the nginx error log for INC-2041"}`,
	"POST /api/shell/sessions/{id}/exec": `{"command": "tail -n 50 /var/log/nginx/error.log"}`,

	// software
	"POST /api/software":       softwarePackageExample,
	"POST /api/software/adopt": `{"name": "jq", "version": "1.7.1", "platforms": ["linux"]}`,
	"POST /api/software/deploy": `{
		"package_id": "sw-7d3b9f1a5e2c48b6a0d4f8e2c6b1a9d5",
		"operation": "install",
		"agent_ids": ["agt-4f2a9c1e7b3d48e6a05c9d2f81b7e3a4", "agt-9b1d7e3a5c2f48d0a6e4b8c1f3d5a7e9"]
	}`,
	"PUT /api/software/{id}": softwarePackageExample,

	// software-inventory
	"POST /api/software-inventory/product/{key}/remove-unused": `{"unused_days": 90, "dry_run": true}`,

	// surveys
	"POST /api/surveys": surveyExample,
	// The laptop survey again, to one of the workstations it went to.
	"POST /api/surveys/{id}/send": `{"agent_ids": ["agt-9b1d7e3a5c2f48d0a6e4b8c1f3d5a7e9"]}`,
	"PUT /api/surveys/{id}":       surveyExample,

	// tokens
	"POST /api/admin/tokens":     `{"name": "Copilot in VS Code (read-only)", "permissions": ["fleet.read"], "expires_days": 90, "mcp_only": true}`,
	"PUT /api/admin/tokens/{id}": `{"name": "SIEM session transcript export", "permissions": ["sessions.audit", "alerts.triage"], "approval_exempt": false, "mcp_only": false}`,

	// triage: a ServiceNow incident about web-01, worked from its item.
	"POST /api/triage/items": `{
		"source": "servicenow",
		"external_ref": "9d385017c611228701d22104cc95c371",
		"external_number": "INC0010023",
		"external_url": "https://example.service-now.com/nav_to.do?uri=incident.do?sys_id=9d385017c611228701d22104cc95c371",
		"title": "Deployment scripts fail on web-01: jq not found",
		"description": "The nightly release job stops at its first JSON step.",
		"hostname": "web-01",
		"serial": "VMW-42-1c-8e-4a-2f-6b-9d",
		"ticket_state": "2",
		"ticket_state_label": "In Progress",
		"ticket_active": true,
		"ticket_updated_at": "2026-10-20 07:58:10"
	}`,
	"PUT /api/triage/items/{id}":                  `{"status": "in_progress", "assignee": "jdoe", "note": "jq is missing; installing it"}`,
	"POST /api/triage/items/{id}/notes":           `{"body": "Release job passes again after the install."}`,
	"POST /api/triage/items/{id}/fix":             `{"kind": "package", "package_id": "sw-7d3b9f1a5e2c48b6a0d4f8e2c6b1a9d5", "operation": "install"}`,
	"POST /api/triage/items/{id}/similar/preview": `{"fix_id": "trf-3e7a1c9f5b2d48e6a0c4d8b2f6e1a9c3", "group_id": "cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"}`,
	"POST /api/triage/items/{id}/similar":         `{"fix_id": "trf-3e7a1c9f5b2d48e6a0c4d8b2f6e1a9c3", "group_id": "cgrp-1c8e4a2f6b9d43e7a5c0f2b8d6e4a1c3"}`,

	// tracked-products
	"POST /api/tracked-products":     trackedProductExample,
	"PUT /api/tracked-products/{id}": trackedProductExample,

	// users
	// The placeholder is shorter than the 12 characters a password needs,
	// so sent as written it creates nobody: it is not a password anyone
	// reading the spec could sign in with.
	"POST /api/admin/users":             `{"username": "jdoe", "password": "<password>", "display_name": "Jane Doe"}`,
	"POST /api/admin/users/{id}/active": `{"active": false}`,
	"POST /api/admin/users/{id}/admin":  `{"is_admin": false}`,
	"POST /api/admin/users/{id}/roles":  `{"role_id": "role-5e1b9d3f7a2c46e8b0d4a6c2e8f1b3d7"}`,

	// mfa: a placeholder where the authenticator's current code goes, so
	// sent as written each is refused as a wrong code.
	"POST /api/me/mfa/enable":         `{"code": "<6-digit code>"}`,
	"POST /api/me/mfa/recovery-codes": `{"code": "<6-digit code>"}`,
	"POST /api/me/mfa/disable":        `{"code": "<6-digit code>"}`,

	// saas: an app no real site belongs to.
	"POST /api/saas/apps": `{"id": "example-crm", "name": "Example CRM", "domains": ["crm.example.com"]}`,
	"PUT /api/saas/apps/{id}": `{"name": "Example CRM", "domains": ["crm.example.com", "files.crm.example.com"],
		"scoring": {"ttfb_good_ms": 800, "ttfb_poor_ms": 1800, "load_good_ms": 4000, "load_poor_ms": 12000, "error_rate_good": 0.01, "error_rate_poor": 0.1,
			"js_errors_good": 1, "js_errors_poor": 5, "weight_ttfb": 30, "weight_load": 40, "weight_errors": 30, "weight_js_errors": 0}}`,

	// watchlists
	"POST /api/watchlists":     watchlistExample,
	"PUT /api/watchlists/{id}": watchlistExample,
}

const threatBriefBodyExample = `{
	"title": "PHP2Shell: CVE-2026-109618 and CVE-2026-109619",
	"cves": ["CVE-2026-109618", "CVE-2026-109619"],
	"summary": "Two critical PHP flaws let an unauthenticated request run code on a web server.",
	"mitigation": "Update PHP to 8.5.12, 8.4.27, 8.3.36 or 8.2.35.",
	"refs": [{"label": "PHP.net advisory", "url": "https://www.php.net/ChangeLog-8.php"}],
	"rule": {"label": "PHP", "apps": ["php[0-9.]*(-cli|-fpm|-common)?"], "processes": ["php-fpm"]},
	"questions": ["get hostname and processes.name from all machines with processes.name contains php"]
}`
