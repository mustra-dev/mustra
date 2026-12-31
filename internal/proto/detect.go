package proto

// YARA scans: the rules travel with the command, the walk happens on the
// endpoint, and what comes back is which files matched which rules, with
// each file's hash and a few truncated string matches. File contents never
// leave the machine beyond those snippets.

// SensorYara is the snapshot kind a YARA scan report travels on. Like
// Reveal's, it is not a periodic sensor: it uses the durable snapshot path
// so a report survives the agent losing the server mid-scan.
const SensorYara SensorKind = "yara"

// YaraRuleSpec is one rule as the server stores it: the source is
// compiled on the endpoint by the same package that validated it. From
// YaraLevel 3 the source may hold more than one rule, the ones that the rule
// called Name depends on, and only that one is reported.
type YaraRuleSpec struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source"`
}

// YaraOriginFileChange is the Origin of a scan of files that just changed.
// Its paths are names, not patterns.
const YaraOriginFileChange = "file_change"

// YaraNoSuchScan is what "yara_cancel" answers about a scan the agent does
// not have. Servers compare it, so its text stays.
const YaraNoSuchScan = "no such scan is running or queued"

// YaraScanJob carries a scan for "yara_scan". The agent answers
// "started" (or "queued") immediately and publishes a YaraScanReport when
// the walk finishes. Zero limits take the agent's defaults; the agent
// also caps every limit, whatever the server asks.
type YaraScanJob struct {
	ScanID string         `json:"scan_id"`
	Rules  []YaraRuleSpec `json:"rules"`
	// Paths are files, directories (walked recursively) or glob patterns
	// (filepath.Match syntax). From YaraLevel 2, ** stands for any number of
	// folders, as in evidence paths; an older agent reads it as *.
	Paths []string `json:"paths"`
	// Exclude names directories never entered: a bare name matches at any
	// depth, a path matches by prefix.
	Exclude           []string `json:"exclude,omitempty"`
	MaxFileBytes      int64    `json:"max_file_bytes,omitempty"`
	MaxFiles          int      `json:"max_files,omitempty"`
	TimeBudgetSeconds int      `json:"time_budget_seconds,omitempty"`
	// Memory asks for the memory of running processes instead of files;
	// Paths is then empty, which an agent before YaraLevel 3 refuses.
	Memory *YaraMemoryTarget `json:"memory,omitempty"`
	// Origin is "manual" or "file_change" (a scan the server started
	// because integrity monitoring reported the file changed).
	Origin string `json:"origin,omitempty"`
}

// YaraMemoryTarget says which processes a memory scan reads. The agent never
// reads itself, and says how many others it could not read.
type YaraMemoryTarget struct {
	// Processes are names, which may contain * and ?, compared without
	// regard to case. Empty means every process.
	Processes []string `json:"processes,omitempty"`
}

// YaraNotEvaluated is a rule that could not be decided on some of the files
// or processes, so that nobody takes the absence of a match for an answer.
type YaraNotEvaluated struct {
	RuleID string `json:"rule_id"`
	Rule   string `json:"rule"`
	// Reason is the first one met.
	Reason string `json:"reason"`
	// Count is on how many files or processes; Example is one of them.
	Count   int    `json:"count"`
	Example string `json:"example,omitempty"`
}

// YaraMemoryHit is one matched string in a process: where, never what.
type YaraMemoryHit struct {
	ID string `json:"id"`
	// Address and Region are hexadecimal, as in /proc/<pid>/maps.
	Address string `json:"address"`
	Length  int    `json:"length"`
	Region  string `json:"region"`
	Perms   string `json:"perms"`
	// Path is the file or the special area the region belongs to, if any.
	Path string `json:"path,omitempty"`
}

// YaraProcessMatch is one rule matching one process.
type YaraProcessMatch struct {
	RuleID   string `json:"rule_id"`
	Rule     string `json:"rule"`
	PID      int32  `json:"pid"`
	Name     string `json:"name"`
	Exe      string `json:"exe,omitempty"`
	Username string `json:"username,omitempty"`
	// StartedAt tells the process from a later one with the same PID.
	StartedAt string `json:"started_at,omitempty"`
	// Partial says that not all of the process was read, so that a rule
	// asking for the absence of something may be wrong here.
	Partial bool            `json:"partial,omitempty"`
	Strings []YaraMemoryHit `json:"strings,omitempty"`
}

// YaraStringHit is one matched string occurrence. Data is printable ASCII
// with every other byte written \xNN, cut to 64 bytes.
type YaraStringHit struct {
	ID     string `json:"id"`
	Offset int64  `json:"offset"`
	Length int    `json:"length"`
	Data   string `json:"data"`
}

// YaraFileMatch is one rule matching one file.
type YaraFileMatch struct {
	RuleID  string          `json:"rule_id"`
	Rule    string          `json:"rule"`
	Path    string          `json:"path"`
	SHA256  string          `json:"sha256"`
	Size    int64           `json:"size"`
	Strings []YaraStringHit `json:"strings,omitempty"`
}

// YaraScanReport is what the agent publishes when a scan ends.
type YaraScanReport struct {
	ScanID       string          `json:"scan_id"`
	AgentID      string          `json:"agent_id"`
	Origin       string          `json:"origin,omitempty"`
	Started      string          `json:"started"`
	Finished     string          `json:"finished"`
	FilesScanned int             `json:"files_scanned"`
	FilesSkipped int             `json:"files_skipped"`
	BytesScanned int64           `json:"bytes_scanned"`
	Truncated    bool            `json:"truncated,omitempty"`
	Cancelled    bool            `json:"cancelled,omitempty"`
	Error        string          `json:"error,omitempty"`
	Matches      []YaraFileMatch `json:"matches"`
	// NotEvaluated lists the rules left undecided, from YaraLevel 3.
	NotEvaluated []YaraNotEvaluated `json:"not_evaluated,omitempty"`

	// The rest is for a scan of memory. Skipped counts processes by why
	// they were not read; Partial are read, but not completely.
	Memory           bool               `json:"memory,omitempty"`
	ProcessesScanned int                `json:"processes_scanned,omitempty"`
	ProcessesPartial int                `json:"processes_partial,omitempty"`
	ProcessesSkipped map[string]int     `json:"processes_skipped,omitempty"`
	ProcessMatches   []YaraProcessMatch `json:"process_matches,omitempty"`
}
