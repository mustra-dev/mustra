package sigma

// What mustra can see, per Sigma logsource category, and what each Sigma
// field is read from. A rule whose logsource is not listed here, or that
// names a field not listed for its category, is refused at import: a rule
// that loaded but could never fire would read as "nothing happened".

// FieldDoc is one row of the documented mapping table.
type FieldDoc struct {
	Sigma  string `json:"sigma"`
	Mustra string `json:"mustra"`
	Note   string `json:"note,omitempty"`
}

// CategoryDoc describes one supported logsource category.
type CategoryDoc struct {
	Category string     `json:"category"`
	Kind     string     `json:"kind"` // the mustra event stream it is evaluated on
	Products []string   `json:"products"`
	Source   string     `json:"source"`
	Fields   []FieldDoc `json:"fields"`
}

type category struct {
	kind     string
	ops      []string // event operations the category covers; empty is all
	products []string
	fields   map[string]bool

	// Of a log (see logs.go), whose fields are not known beforehand.
	anyField bool
	ids      []string // the only event IDs of the category
	pin      string   // the field that says what kind of event it is
	needPin  bool     // a rule has to name values of pin

	// of is the title of a rule that counts, whose fields are those it
	// counts by: all that the events of one count have in common.
	of string
}

func (c category) has(field string) bool { return c.anyField || c.fields[field] }

var processFields = []FieldDoc{
	{"Image", "process.exe", "Full path of the executable; the process name when the path could not be read before the process exited."},
	{"CommandLine", "process.command_line", "Empty when the process exited before its command line could be read."},
	{"ParentImage", "process.parent_exe", "Full path of the parent's executable, else the parent's name. Reported by agents newer than 1.7.2."},
	{"ParentCommandLine", "process.parent_command_line", "Reported by agents newer than 1.7.2."},
	{"User", "process.user", "As the operating system names the account (DOMAIN\\user on Windows)."},
	{"ProcessId", "process.pid", ""},
	{"ParentProcessId", "process.ppid", ""},
	{"CurrentDirectory", "process.cwd", "Reported by agents newer than 1.7.2; often unreadable for processes of other users on macOS."},
}

var fileFields = []FieldDoc{
	{"TargetFilename", "file.path", "Only paths inside the integrity watch set report events."},
}

var networkFields = []FieldDoc{
	{"Image", "network.process", "The process name, or path where the source reports one (Sysmon)."},
	{"User", "network.user", ""},
	{"Protocol", "network.protocol", "tcp or udp."},
	{"Initiated", "network.direction", "'true' for an outbound connection, 'false' for a listener."},
	{"SourceIp", "network.local_ip", ""},
	{"SourcePort", "network.local_port", ""},
	{"DestinationIp", "network.remote_ip", ""},
	{"DestinationPort", "network.remote_port", ""},
}

var dnsFields = []FieldDoc{
	{"QueryName", "dns.query", ""},
	{"QueryResults", "dns.answers", ""},
	{"Image", "dns.process", "The process name, where the source reports one."},
}

var registryFields = []FieldDoc{
	{"TargetObject", "registry.key + \\ + registry.value", "The key, followed by the value name when a value was set or deleted."},
	{"Details", "registry.data", ""},
	{"EventType", "registry.op", "SetValue, CreateKey, DeleteKey or DeleteValue."},
	{"Image", "registry.process", ""},
	{"User", "registry.user", ""},
}

var all3 = []string{"windows", "linux", "macos"}

func fieldSet(docs []FieldDoc) map[string]bool {
	m := map[string]bool{}
	for _, d := range docs {
		m[d.Sigma] = true
	}
	return m
}

var categories = map[string]category{
	"process_creation":   {kind: "process", products: all3, fields: fieldSet(processFields)},
	"file_event":         {kind: "file", ops: []string{"create", "write"}, products: all3, fields: fieldSet(fileFields)},
	"file_change":        {kind: "file", ops: []string{"write"}, products: all3, fields: fieldSet(fileFields)},
	"file_delete":        {kind: "file", ops: []string{"remove"}, products: all3, fields: fieldSet(fileFields)},
	"file_rename":        {kind: "file", ops: []string{"rename"}, products: all3, fields: fieldSet(fileFields)},
	"network_connection": {kind: "network", products: all3, fields: fieldSet(networkFields)},
	"dns_query":          {kind: "dns", products: []string{"windows"}, fields: fieldSet(dnsFields)},
	"dns":                {kind: "dns", products: []string{"windows"}, fields: fieldSet(dnsFields)},
	"registry_event":     {kind: "registry", products: []string{"windows"}, fields: fieldSet(registryFields)},
	"registry_set":       {kind: "registry", ops: []string{"set"}, products: []string{"windows"}, fields: fieldSet(registryFields)},
	"registry_add":       {kind: "registry", ops: []string{"create"}, products: []string{"windows"}, fields: fieldSet(registryFields)},
	"registry_delete":    {kind: "registry", ops: []string{"delete"}, products: []string{"windows"}, fields: fieldSet(registryFields)},
}

// Categories is the documented mapping, in display order.
var Categories = []CategoryDoc{
	{"process_creation", "process", all3, "Live Activity process starts: the kernel exec feed on Linux, process-table sampling on Windows and macOS.", processFields},
	{"file_event", "file", all3, "Integrity monitoring file events (create, write) inside the watch set.", fileFields},
	{"file_change", "file", all3, "Integrity monitoring file events (write) inside the watch set.", fileFields},
	{"file_delete", "file", all3, "Integrity monitoring file events (remove) inside the watch set.", fileFields},
	{"file_rename", "file", all3, "Integrity monitoring file events (rename) inside the watch set.", fileFields},
	{"network_connection", "network", all3, "The connection-table recorder, plus Sysmon event 3 where Sysmon is installed.", networkFields},
	{"dns_query", "dns", []string{"windows"}, "The Windows DNS client cache recorder, plus Sysmon event 22.", dnsFields},
	{"registry_event", "registry", []string{"windows"}, "The persistence-key registry recorder, plus Sysmon 12/13/14.", registryFields},
	{"registry_set", "registry", []string{"windows"}, "As registry_event, value writes only.", registryFields},
	{"registry_add", "registry", []string{"windows"}, "As registry_event, key creation only.", registryFields},
	{"registry_delete", "registry", []string{"windows"}, "As registry_event, deletions only.", registryFields},
}
