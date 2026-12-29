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
// compiled on the endpoint by the same package that validated it.
type YaraRuleSpec struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source"`
}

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
	// Origin is "manual" or "file_change" (a scan the server started
	// because integrity monitoring reported the file changed).
	Origin string `json:"origin,omitempty"`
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
}
