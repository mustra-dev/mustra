package proto

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

// Forensic evidence collection: files, a directory, a process's memory or a
// predefined triage set, pulled off one endpoint with a chain of custody.
//
// The server sends "collect_evidence" on the command channel. The agent
// checks what it can at once (that the process is still the one the
// operator saw, that the platform can do it) and answers; it then collects
// into a staging file, hashes it, and uploads it in chunks on
// beacon.evidence.<agent id> (EvidenceUpload). The final outcome goes out on
// the durable action-result path like every other long job, Kind
// "evidence". The server re-hashes what it received and refuses a mismatch.

// Evidence kinds.
const (
	EvidenceFiles     = "files"
	EvidenceDirectory = "directory"
	EvidenceMemory    = "memory"
	EvidenceTriage    = "triage"
)

// EvidenceJob is the collect_evidence command's payload.
type EvidenceJob struct {
	// ID names the evidence record on the server; every upload chunk
	// carries it.
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Token is a per-collection secret the upload presents with the ID, so
	// an upload is only accepted for a collection this agent was actually
	// asked for, by this command.
	Token string `json:"token"`
	// Paths are file paths or glob patterns for "files", and the one
	// directory for "directory".
	Paths []string `json:"paths,omitempty"`
	// PID and ProcessName select the process for "memory". The name is
	// checked against the live process before anything is read, as for
	// kill_process: a PID recycled since the operator saw it is refused.
	PID         int32  `json:"pid,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	// Registers asks for the registers of a Linux process's threads too,
	// which stops the process for a moment. An agent that does not know it
	// leaves them out, and its manifest says so.
	Registers bool `json:"registers,omitempty"`
	// MaxBytes caps the artifact the agent uploads: collection stops, and
	// the job fails or is marked truncated, rather than send more.
	MaxBytes int64 `json:"max_bytes"`
	// MaxFiles caps how many files a "directory" or "files" collection
	// includes.
	MaxFiles int `json:"max_files,omitempty"`
	// Days is how far back a triage bundle's event logs and journal reach.
	Days int `json:"days,omitempty"`
}

// EvidenceUpload is one request on beacon.evidence.<agent id>.
type EvidenceUpload struct {
	// Op is "begin" (declares the artifact and asks where to resume),
	// "chunk" (bytes at Offset) or "finish" (asks the server to verify).
	Op    string `json:"op"`
	ID    string `json:"id"`
	Token string `json:"token"`
	// Begin: the artifact as the endpoint hashed it, and its manifest.
	Name     string            `json:"name,omitempty"`
	Size     int64             `json:"size,omitempty"`
	SHA256   string            `json:"sha256,omitempty"`
	Manifest *EvidenceManifest `json:"manifest,omitempty"`
	// Chunk.
	Offset int64  `json:"offset,omitempty"`
	Data   []byte `json:"data,omitempty"`
}

// EvidenceUploadReply answers an EvidenceUpload.
type EvidenceUploadReply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Offset is how many bytes the server holds: where the next chunk
	// starts. A chunk sent at any other offset is refused with this set,
	// so the agent seeks rather than corrupt the file.
	Offset int64 `json:"offset"`
	// Abort tells the agent to stop and forget the collection: it was
	// deleted, failed, or will never be accepted. Retrying cannot help.
	Abort bool `json:"abort,omitempty"`
}

// EvidenceManifest describes what an artifact contains, as the endpoint saw
// it when collecting. It is stored with the record, so the chain of custody
// says which files went in with what hash, and what was left out and why.
type EvidenceManifest struct {
	// Format is "raw" (one file, as is), "zip", "elf-core" (Linux process
	// memory) or "minidump" (Windows).
	Format  string              `json:"format"`
	Files   []EvidenceFileEntry `json:"files,omitempty"`
	Skipped []EvidenceSkip      `json:"skipped,omitempty"`
	// Truncated is set when a cap stopped collection early: the artifact
	// holds what fitted.
	Truncated bool `json:"truncated,omitempty"`
	// Process describes the process a memory dump came from.
	Process *EvidenceProcess `json:"process,omitempty"`
	// Regions are a Linux dump's memory regions; Dumped false lists one
	// left out (file-backed read-only mappings are on disk already).
	Regions []EvidenceRegion `json:"regions,omitempty"`
	Notes   []string         `json:"notes,omitempty"`
	// Collector and AgentVersion say what produced the artifact.
	AgentVersion string `json:"agent_version,omitempty"`
	OS           string `json:"os,omitempty"`
	Hostname     string `json:"hostname,omitempty"`
	CollectedAt  string `json:"collected_at,omitempty"`
}

// EvidenceFileEntry is one file inside a collected artifact.
type EvidenceFileEntry struct {
	// Path is where it was on the endpoint; Name where it is in the archive.
	Path    string `json:"path"`
	Name    string `json:"name,omitempty"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	ModTime string `json:"mod_time,omitempty"`
	Mode    string `json:"mode,omitempty"`
	// Source is what produced a triage entry that is not a file on disk:
	// the command or collector whose output it is.
	Source string `json:"source,omitempty"`
}

// EvidenceSkip is something asked for that is not in the artifact.
type EvidenceSkip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// EvidenceProcess identifies the process a memory dump came from.
type EvidenceProcess struct {
	PID        int32  `json:"pid"`
	Name       string `json:"name"`
	Exe        string `json:"exe,omitempty"`
	Cmdline    string `json:"cmdline,omitempty"`
	Username   string `json:"username,omitempty"`
	CreateTime int64  `json:"create_time_ms,omitempty"`
}

// EvidenceRegion is one mapping of a Linux process.
type EvidenceRegion struct {
	Start  string `json:"start"`
	End    string `json:"end"`
	Perms  string `json:"perms"`
	Path   string `json:"path,omitempty"`
	Dumped bool   `json:"dumped"`
	// UnreadablePages counts pages the kernel refused to read; they are
	// zero-filled in the dump so offsets stay right.
	UnreadablePages int `json:"unreadable_pages,omitempty"`
}

// evidenceSegments splits a path the way the endpoint's system does; a
// backslash is part of a name anywhere but on Windows.
func evidenceSegments(p string, windows bool) []string {
	return strings.FieldsFunc(p, func(r rune) bool { return r == '/' || windows && r == '\\' })
}

// RecursiveEvidencePattern reports a pattern that uses **, which an agent
// reports understanding (AgentSettings.RecursiveGlobs) and an older one reads
// as a single *.
func RecursiveEvidencePattern(p string, windows bool) bool {
	return slices.ContainsFunc(evidenceSegments(p, windows), func(s string) bool { return strings.Contains(s, "**") })
}

// CheckEvidencePattern validates a pattern that uses **: a full path, with
// each ** standing for whole folders. The server and the agent both apply it.
func CheckEvidencePattern(p string, windows bool) error {
	if !RecursiveEvidencePattern(p, windows) {
		return nil
	}
	if windows && !IsWindowsPath(p) || !windows && !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%s: a pattern with ** must be a full local path", p)
	}
	for _, s := range evidenceSegments(p, windows) {
		if s == ".." {
			return fmt.Errorf("%s: a pattern with ** cannot contain ..", p)
		}
		if s != "**" && strings.Contains(s, "**") {
			return fmt.Errorf("%s: ** stands for whole folders, as in /var/www/**/*.php; use * within a name", p)
		}
		if _, err := path.Match(s, ""); err != nil {
			return fmt.Errorf("%s: %q is not a valid pattern", p, s)
		}
	}
	return nil
}
