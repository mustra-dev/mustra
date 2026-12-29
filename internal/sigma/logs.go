package sigma

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Rules on event logs: a logsource service of Windows (security, system,
// powershell and so on), the categories whose events come from Sysmon or
// PowerShell, and auditd and the system logs on Linux.
//
// These are not events mustra collects for every endpoint. The rules
// themselves go to the endpoints, which read the logs they name and send only
// the events that match one; the server then evaluates them like any other.
// An event has the names its log uses, so any field name is accepted.

// KindLog is the event stream of these rules.
const KindLog = "log"

// The channels of Linux: audit records, and the parts of the system log that
// Sigma rules name. They are read from the systemd journal, or from the text
// files where there is none.
const (
	Auditd = "auditd"
	Auth   = "auth"
	Clamav = "clamav"
	Cron   = "cron"
	Sshd   = "sshd"
	Sudo   = "sudo"
	Syslog = "syslog"
	Vsftpd = "vsftpd"
)

// linuxServices says what each logsource service of Linux is read from.
var linuxServices = map[string]string{
	Auditd: "/var/log/audit/audit.log",
	Auth:   "system log: sign-ins and changes of rights (facilities auth and authpriv)",
	Clamav: "system log: clamd and freshclam",
	Cron:   "system log: cron",
	Sshd:   "system log: sshd",
	Sudo:   "system log: sudo",
	Syslog: "system log, all of it",
	Vsftpd: "system log: vsftpd",
}

const (
	chSecurity   = "Security"
	chSysmon     = "Microsoft-Windows-Sysmon/Operational"
	chPowerShell = "Microsoft-Windows-PowerShell/Operational"
	chPwshCore   = "PowerShellCore/Operational"
	chClassic    = "Windows PowerShell"
)

// windowsServices gives the channels of each logsource service, as Sigma's
// own mapping for Windows does. Analytic and debug channels are missing
// because Windows takes no subscriptions to them.
var windowsServices = map[string][]string{
	"application":           {"Application"},
	"security":              {chSecurity},
	"system":                {"System"},
	"sysmon":                {chSysmon},
	"powershell":            {chPowerShell, chPwshCore},
	"powershell-classic":    {chClassic},
	"applocker":             {"Microsoft-Windows-AppLocker/EXE and DLL", "Microsoft-Windows-AppLocker/MSI and Script", "Microsoft-Windows-AppLocker/Packaged app-Deployment", "Microsoft-Windows-AppLocker/Packaged app-Execution"},
	"appmodel-runtime":      {"Microsoft-Windows-AppModel-Runtime/Admin"},
	"appxdeployment-server": {"Microsoft-Windows-AppXDeploymentServer/Operational"},
	"appxpackaging-om":      {"Microsoft-Windows-AppxPackaging/Operational"},
	"bits-client":           {"Microsoft-Windows-Bits-Client/Operational"},
	"capi2":                 {"Microsoft-Windows-CAPI2/Operational"},
	"certificateservicesclient-lifecycle-system": {"Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational"},
	"codeintegrity-operational":                  {"Microsoft-Windows-CodeIntegrity/Operational"},
	"dhcp":                                       {"Microsoft-Windows-DHCP-Server/Operational"},
	"diagnosis-scripted":                         {"Microsoft-Windows-Diagnosis-Scripted/Operational"},
	"dns-client":                                 {"Microsoft-Windows-DNS-Client/Operational"},
	"dns-server":                                 {"DNS Server"},
	"dns-server-audit":                           {"Microsoft-Windows-DNSServer/Audit"},
	"driver-framework":                           {"Microsoft-Windows-DriverFrameworks-UserMode/Operational"},
	"firewall-as":                                {"Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"},
	"iis-configuration":                          {"Microsoft-IIS-Configuration/Operational"},
	"lsa-server":                                 {"Microsoft-Windows-LSA/Operational"},
	"msexchange-management":                      {"MSExchange Management"},
	"ntlm":                                       {"Microsoft-Windows-NTLM/Operational"},
	"openssh":                                    {"OpenSSH/Operational"},
	"printservice-admin":                         {"Microsoft-Windows-PrintService/Admin"},
	"printservice-operational":                   {"Microsoft-Windows-PrintService/Operational"},
	"security-mitigations":                       {"Microsoft-Windows-Security-Mitigations/KernelMode", "Microsoft-Windows-Security-Mitigations/UserMode"},
	"shell-core":                                 {"Microsoft-Windows-Shell-Core/Operational"},
	"smbclient-connectivity":                     {"Microsoft-Windows-SmbClient/Connectivity"},
	"smbclient-security":                         {"Microsoft-Windows-SmbClient/Security"},
	"smbserver-connectivity":                     {"Microsoft-Windows-SMBServer/Connectivity"},
	"taskscheduler":                              {"Microsoft-Windows-TaskScheduler/Operational"},
	"terminalservices-localsessionmanager":       {"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"},
	"vhdmp":                                      {"Microsoft-Windows-VHDMP-Operational"},
	"windefend":                                  {"Microsoft-Windows-Windows Defender/Operational"},
	"wmi":                                        {"Microsoft-Windows-WMI-Activity/Operational"},
}

func winLog(channels []string, ids ...string) category {
	c := category{kind: KindLog, ops: channels, products: []string{"windows"}, anyField: true, ids: ids, pin: "EventID"}
	// These two can write thousands of events a minute.
	c.needPin = slices.Contains(channels, chSecurity) || slices.Contains(channels, chSysmon)
	return c
}

// logCategories are the categories that are certain events of a log.
var logCategories = map[string]category{
	"ps_script":                 winLog([]string{chPowerShell, chPwshCore}, "4104"),
	"ps_module":                 winLog([]string{chPowerShell, chPwshCore}, "4103"),
	"ps_classic_start":          winLog([]string{chClassic}, "400"),
	"ps_classic_provider_start": winLog([]string{chClassic}, "600"),
	"process_termination":       winLog([]string{chSysmon}, "5"),
	"driver_load":               winLog([]string{chSysmon}, "6"),
	"image_load":                winLog([]string{chSysmon}, "7"),
	"create_remote_thread":      winLog([]string{chSysmon}, "8"),
	"raw_access_thread":         winLog([]string{chSysmon}, "9"),
	"process_access":            winLog([]string{chSysmon}, "10"),
	"create_stream_hash":        winLog([]string{chSysmon}, "15"),
	"pipe_created":              winLog([]string{chSysmon}, "17", "18"),
	"wmi_event":                 winLog([]string{chSysmon}, "19", "20", "21"),
	"process_tampering":         winLog([]string{chSysmon}, "25"),
	"file_block_executable":     winLog([]string{chSysmon}, "27"),
	"file_executable_detected":  winLog([]string{chSysmon}, "29"),
}

func linuxLog(service string) category {
	c := category{kind: KindLog, ops: []string{service}, products: []string{"linux"}, anyField: true}
	if service == Auditd {
		c.pin = "type"
	}
	return c
}

func init() {
	for name, c := range logCategories {
		categories[name] = c
	}
}

// ServiceDoc describes a supported logsource service, or a category that is
// certain events of a log.
type ServiceDoc struct {
	// Name is the service or category as a rule writes it.
	Name string `json:"name"`
	// Category is true for a category.
	Category bool   `json:"category,omitempty"`
	Product  string `json:"product"`
	// Channels are the logs it is read from. For Linux it is a description.
	Channels []string `json:"channels"`
	// EventIDs are the only events of a category; empty is all.
	EventIDs []string `json:"event_ids,omitempty"`
}

// Services is what rules on event logs can name, in display order.
var Services = func() []ServiceDoc {
	var out []ServiceDoc
	for name, ch := range windowsServices {
		out = append(out, ServiceDoc{Name: name, Product: "windows", Channels: ch})
	}
	for name, c := range logCategories {
		out = append(out, ServiceDoc{Name: name, Category: true, Product: "windows", Channels: c.ops, EventIDs: c.ids})
	}
	for name, from := range linuxServices {
		out = append(out, ServiceDoc{Name: name, Product: "linux", Channels: []string{from}})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return !out[i].Category
		}
		return out[i].Name < out[j].Name
	})
	return out
}()

// service finds the log a logsource service names.
func (p *docParser) service(n *yaml.Node, product string) category {
	name := strings.ToLower(n.Value)
	if ch, ok := windowsServices[name]; ok && (product == "" || product == "windows") {
		return winLog(ch)
	}
	if _, ok := linuxServices[name]; ok && (product == "" || product == "linux") {
		return linuxLog(name)
	}
	var names []string
	for _, s := range Services {
		if !s.Category && (product == "" || product == s.Product) {
			names = append(names, s.Name)
		}
	}
	if len(names) == 0 {
		p.fail(n, "mustra reads no logs of %s for rules", product)
	}
	p.fail(n, "logsource service %q%s is a log mustra does not read; it reads: %s", n.Value,
		map[bool]string{true: " of " + product}[product != ""], strings.Join(names, ", "))
	return category{}
}

// LogNeed is a log that a rule is evaluated on.
type LogNeed struct {
	// Channel is a Windows event log channel, or one of Linux (Auditd, Sshd
	// and so on).
	Channel string
	// IDs are the only event IDs (for Auditd, record types) the rule can
	// match; empty means that any could.
	IDs []string
}

// Logs are the logs the rule itself reads, not those of its Parts.
func (r *Rule) Logs() []LogNeed {
	if r.Kind != KindLog {
		return nil
	}
	out := make([]LogNeed, len(r.ops))
	for i, ch := range r.ops {
		out[i] = LogNeed{Channel: ch, IDs: r.pins}
	}
	return out
}

// OnProduct says whether the rule can match events of an operating system.
func (r *Rule) OnProduct(os string) bool {
	if os == "darwin" {
		os = "macos"
	}
	return r.product == "" || r.product == os
}

// Sample makes an event of fields given without saying where they are from,
// so that the rule would look at it.
func (r *Rule) Sample(fields map[string]string) Event {
	ev := Event{Kind: r.Kind, Fields: fields}
	if len(r.ops) > 0 {
		ev.Op = r.ops[0]
	}
	if len(r.ids) > 0 && fields["EventID"] == "" {
		ev.Fields = map[string]string{"EventID": r.ids[0]}
		for k, v := range fields {
			ev.Fields[k] = v
		}
	}
	return ev
}

// setPins works out which events the rule can match at all.
func (p *docParser) setPins(r *Rule, cat category, at *yaml.Node) {
	if cat.kind != KindLog {
		return
	}
	r.ids = cat.ids
	pins, bounded := r.cond.pins(r.searches)
	switch {
	case len(cat.ids) > 0 && bounded:
		pins = intersect(cat.ids, pins)
	case len(cat.ids) > 0:
		pins, bounded = cat.ids, true
	}
	switch {
	case !bounded && cat.needPin:
		p.fail(at, "a rule on this log has to say which events it is about, with EventID values that every match needs: the log is too busy to read whole")
	case bounded && len(pins) == 0:
		p.fail(at, "no event can match: the condition asks for different values of %s at once", cat.pin)
	case bounded:
		r.pins = slices.Clone(pins)
		slices.Sort(r.pins)
		r.pins = slices.Compact(r.pins)
	}
}

// pinned returns the plain values a field is compared with, or nil when they
// do not say which events can match.
func pinned(cat category, field string, mods []string, v *yaml.Node) []string {
	if cat.pin == "" || field != cat.pin || len(mods) > 0 {
		return nil
	}
	items := []*yaml.Node{v}
	if v.Kind == yaml.SequenceNode {
		items = v.Content
	}
	var out []string
	for _, n := range items {
		if n.Kind != yaml.ScalarNode || n.Tag == "!!null" || n.Value == "" || strings.ContainsAny(n.Value, `*?\`) {
			return nil
		}
		s := strings.ToUpper(n.Value)
		if cat.pin == "EventID" {
			id, err := strconv.ParseUint(s, 10, 16)
			if err != nil || strconv.FormatUint(id, 10) != s {
				return nil
			}
		}
		out = append(out, s)
	}
	return out
}

// The pins of a condition are values of the category's pin field such that
// nothing else can match; the second result is false when there is no such
// set. They may be too many, never too few.

func (s search) pins() ([]string, bool) {
	if len(s.keywords) > 0 || len(s.groups) == 0 {
		return nil, false
	}
	var out []string
	for _, g := range s.groups {
		var own []string
		bounded := false
		for _, fm := range g {
			switch {
			case fm.pins == nil:
			case bounded:
				own = intersect(own, fm.pins)
			default:
				own, bounded = fm.pins, true
			}
		}
		if !bounded {
			return nil, false
		}
		out = append(out, own...)
	}
	return out, true
}

func (c *cRef) pins(s map[string]search) ([]string, bool) { return s[c.name].pins() }

func (c *cNot) pins(map[string]search) ([]string, bool) { return nil, false }

func (c *cAnd) pins(s map[string]search) ([]string, bool) { return allPins(s, c.xs) }

func (c *cOr) pins(s map[string]search) ([]string, bool) { return anyPins(s, c.xs) }

func (c *cOf) pins(s map[string]search) ([]string, bool) {
	xs := make([]cnode, len(c.names))
	for i, n := range c.names {
		xs[i] = &cRef{name: n}
	}
	if c.n == 0 {
		return allPins(s, xs)
	}
	return anyPins(s, xs)
}

func allPins(s map[string]search, xs []cnode) ([]string, bool) {
	var out []string
	bounded := false
	for _, x := range xs {
		p, ok := x.pins(s)
		switch {
		case !ok:
		case bounded:
			out = intersect(out, p)
		default:
			out, bounded = p, true
		}
	}
	return out, bounded
}

func anyPins(s map[string]search, xs []cnode) ([]string, bool) {
	var out []string
	for _, x := range xs {
		p, ok := x.pins(s)
		if !ok {
			return nil, false
		}
		out = append(out, p...)
	}
	return out, true
}

func intersect(a, b []string) []string {
	var out []string
	for _, v := range a {
		if slices.Contains(b, v) {
			out = append(out, v)
		}
	}
	return out
}
