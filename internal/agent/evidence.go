package agent

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	gonats "github.com/nats-io/nats.go"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Forensic evidence collection (proto/evidence.go).
//
// Everything is staged to a file in the agent's data directory, hashed
// there, and only then uploaded, so the hash the endpoint reports is of
// exactly the bytes it sends, and an upload cut off by a reconnect or a
// restart resumes from what the server already holds instead of
// collecting again (a second read of a live log or a process's memory is
// not the same evidence).
//
// Nothing collected is ever opened as anything but bytes: the agent reads
// files and copies them, and the triage set's commands are fixed in this
// file, never taken from the command.

const (
	// evidenceChunk is one upload request's payload. Base64 in JSON makes
	// it about 700 KiB on the wire, under NATS's default 1 MiB limit.
	evidenceChunk = 512 << 10
	// evidenceAttempts is how many failures in a row, while connected, make an
	// upload hopeless, once the evidence is older than evidenceKeep. That is
	// several hours of trying after an endpoint comes back from a long absence.
	evidenceAttempts = 60
	// evidenceKeep is how long evidence is kept for a server that does not
	// take it, such as one that is down for the weekend. What it showed may
	// be gone from the endpoint by then, so giving up early loses it for good.
	evidenceKeep = 7 * 24 * time.Hour
	// evidenceMaxPatterns bounds the paths one "files" job may name.
	evidenceMaxPatterns = 64
	// evidenceDefaultMaxFiles applies when a job does not say.
	evidenceDefaultMaxFiles = 1000
	// evidenceUnsizedTime bounds reading a file that does not say how big it
	// is: some of those under /proc and /sys never end.
	evidenceUnsizedTime = 10 * time.Second
	// evidenceHardMaxBytes is the agent's own ceiling, whatever the server
	// asks for: staging more than this would risk filling the disk.
	evidenceHardMaxBytes = 16 << 30
)

// errEvidenceAbort is an upload the server told the agent to give up.
var errEvidenceAbort = errors.New("the server will not accept this evidence")

// evidenceState is what is persisted beside a staged artifact, so an
// upload can resume after the agent restarts.
type evidenceState struct {
	Job      proto.EvidenceJob       `json:"job"`
	RunID    string                  `json:"run_id"`
	ActionID string                  `json:"action_id"`
	Staged   bool                    `json:"staged"`
	Name     string                  `json:"name,omitempty"`
	Size     int64                   `json:"size,omitempty"`
	SHA256   string                  `json:"sha256,omitempty"`
	Manifest *proto.EvidenceManifest `json:"manifest,omitempty"`
	// held is the most the server said it holds, in this run of the agent.
	held int64
}

// evidenceEnvelope is room for what a message holds besides the manifest.
const evidenceEnvelope = 16 << 10

var evidenceIDPattern = regexp.MustCompile(`^ev-[A-Za-z0-9-]{8,80}$`)

// evidenceRunning holds the collections in progress in this process, so a
// resume at reconnect does not start a second upload of one that is still
// going.
var (
	evidenceMu      sync.Mutex
	evidenceRunning = map[string]bool{}
	// evidenceSlot serialises collections and uploads: two memory dumps at
	// once would double the disk and I/O an incident response already costs.
	// An upload waiting to try again does not hold it.
	evidenceSlot = make(chan struct{}, 1)
)

// inEvidenceSlot runs fn when no other collection or upload does.
func inEvidenceSlot(ctx context.Context, fn func() error) error {
	select {
	case evidenceSlot <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-evidenceSlot }()
	return fn()
}

func (a *Agent) evidenceDir() string {
	return filepath.Join(filepath.Dir(a.cfg.DataDir), "evidence")
}

// startEvidence answers collect_evidence: checks what can be checked now,
// then collects and uploads in the background.
func (a *Agent) startEvidence(ctx context.Context, cmd proto.AgentCommand) proto.AgentCommandResult {
	job := cmd.Evidence
	if job == nil {
		return proto.AgentCommandResult{Error: "collect_evidence needs a job"}
	}
	if !evidenceIDPattern.MatchString(job.ID) || len(job.Token) < 32 {
		return proto.AgentCommandResult{Error: "collect_evidence: malformed evidence id or token"}
	}
	if job.MaxBytes <= 0 || job.MaxBytes > evidenceHardMaxBytes {
		return proto.AgentCommandResult{Error: fmt.Sprintf("collect_evidence: size cap must be between 1 byte and %d bytes", int64(evidenceHardMaxBytes))}
	}
	switch job.Kind {
	case proto.EvidenceFiles:
		if len(job.Paths) == 0 || len(job.Paths) > evidenceMaxPatterns {
			return proto.AgentCommandResult{Error: fmt.Sprintf("name between 1 and %d paths", evidenceMaxPatterns)}
		}
	case proto.EvidenceDirectory:
		if len(job.Paths) != 1 {
			return proto.AgentCommandResult{Error: "name exactly one directory"}
		}
		if fi, err := os.Stat(job.Paths[0]); err != nil {
			return proto.AgentCommandResult{Error: "cannot read " + job.Paths[0] + ": " + err.Error()}
		} else if !fi.IsDir() {
			return proto.AgentCommandResult{Error: job.Paths[0] + " is not a directory; collect it as a file"}
		}
	case proto.EvidenceMemory:
		// Checked now, not when the dump starts, so the operator hears at
		// once that the PID was reused or the platform cannot do it.
		if _, err := confirmProcess(job.PID, job.ProcessName); err != nil {
			return proto.AgentCommandResult{Error: err.Error()}
		}
		if err := memoryDumpSupported(); err != nil {
			return proto.AgentCommandResult{Error: err.Error()}
		}
	case proto.EvidenceTriage:
	default:
		return proto.AgentCommandResult{Error: "unknown evidence kind " + job.Kind}
	}
	if err := os.MkdirAll(a.evidenceDir(), 0o700); err != nil {
		return proto.AgentCommandResult{Error: "cannot create the staging directory: " + err.Error()}
	}
	st := &evidenceState{Job: *job, RunID: cmd.RunID, ActionID: cmd.ActionID}
	if err := a.saveEvidenceState(st); err != nil {
		return proto.AgentCommandResult{Error: "cannot record the collection: " + err.Error()}
	}
	if !claimEvidence(job.ID) {
		return proto.AgentCommandResult{Error: "this collection is already running"}
	}
	go a.runEvidence(ctx, st)
	return proto.AgentCommandResult{OK: true, Output: "collecting " + job.Kind + " evidence"}
}

func claimEvidence(id string) bool {
	evidenceMu.Lock()
	defer evidenceMu.Unlock()
	if evidenceRunning[id] {
		return false
	}
	evidenceRunning[id] = true
	return true
}

func releaseEvidence(id string) {
	evidenceMu.Lock()
	delete(evidenceRunning, id)
	evidenceMu.Unlock()
}

func (a *Agent) evidencePaths(id string) (state, artifact string) {
	return filepath.Join(a.evidenceDir(), id+".json"), filepath.Join(a.evidenceDir(), id+".bin")
}

func (a *Agent) saveEvidenceState(st *evidenceState) error {
	statePath, _ := a.evidencePaths(st.Job.ID)
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statePath)
}

func (a *Agent) dropEvidence(id string) {
	statePath, artifact := a.evidencePaths(id)
	_ = os.Remove(artifact)
	_ = os.Remove(artifact + ".part")
	_ = os.Remove(statePath)
	_ = os.RemoveAll(filepath.Join(a.evidenceDir(), id+".work"))
}

// runEvidence collects (unless already staged), uploads, and reports the
// outcome on the durable path.
func (a *Agent) runEvidence(ctx context.Context, st *evidenceState) {
	defer releaseEvidence(st.Job.ID)
	finish := func(ok bool, detail string) {
		a.reportActionResult(ctx, proto.AgentActionResult{
			RunID: st.RunID, ActionID: st.ActionID, Kind: "evidence", OK: ok, Detail: detail,
		})
		a.dropEvidence(st.Job.ID)
	}
	if !st.Staged {
		if err := inEvidenceSlot(ctx, func() error { return a.collectEvidence(ctx, st) }); err != nil {
			if ctx.Err() != nil {
				return // the agent is stopping; the next start reports it
			}
			a.logger.Warn("evidence collection failed", "id", st.Job.ID, "kind", st.Job.Kind, "error", err)
			// Told to the server directly as well, so the record says why
			// even before the durable result is consumed.
			a.evidenceRequest(ctx, proto.EvidenceUpload{Op: "fail", ID: st.Job.ID, Token: st.Job.Token, Name: err.Error()})
			finish(false, err.Error())
			return
		}
	}
	if err := a.uploadEvidence(ctx, st); err != nil {
		if ctx.Err() != nil {
			return // the agent is stopping; the next start carries on
		}
		if errors.Is(err, errEvidenceAbort) {
			a.logger.Warn("evidence upload refused by the server", "id", st.Job.ID, "error", err)
		} else {
			a.logger.Warn("evidence upload failed", "id", st.Job.ID, "error", err)
		}
		finish(false, "upload failed: "+err.Error())
		return
	}
	a.logger.Info("evidence uploaded", "id", st.Job.ID, "kind", st.Job.Kind, "bytes", st.Size, "sha256", st.SHA256)
	finish(true, fmt.Sprintf("uploaded %s (%d bytes, sha256 %s)", st.Name, st.Size, st.SHA256))
}

// resumeEvidence picks up uploads a previous run of the agent left behind.
// One whose collection was cut short cannot be resumed (it would be a
// second, different read) and is reported failed.
func (a *Agent) resumeEvidence(ctx context.Context) {
	entries, err := os.ReadDir(a.evidenceDir())
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		if !evidenceIDPattern.MatchString(id) {
			_ = os.Remove(filepath.Join(a.evidenceDir(), e.Name()))
			continue
		}
		if claimEvidence(id) {
			a.resumeOne(ctx, id)
			continue
		}
		// Either it was asked for a moment ago, or a run of the agent before
		// this one, in this process, has yet to let go of it.
		go func() {
			for !claimEvidence(id) {
				select {
				case <-ctx.Done():
					return
				case <-time.After(evidenceClaimPoll):
				}
			}
			a.resumeOne(ctx, id)
		}()
	}
}

const evidenceClaimPoll = 500 * time.Millisecond

// resumeOne carries on with one collection, which the caller has claimed.
func (a *Agent) resumeOne(ctx context.Context, id string) {
	statePath, _ := a.evidencePaths(id)
	b, err := os.ReadFile(statePath)
	if err != nil {
		releaseEvidence(id) // finished meanwhile
		return
	}
	var st evidenceState
	if json.Unmarshal(b, &st) != nil || st.Job.ID != id {
		_ = os.Remove(statePath)
		releaseEvidence(id)
		return
	}
	if !st.Staged {
		const why = "the agent restarted while collecting; request the evidence again"
		a.evidenceRequest(ctx, proto.EvidenceUpload{Op: "fail", ID: id, Token: st.Job.Token, Name: why})
		a.reportActionResult(ctx, proto.AgentActionResult{RunID: st.RunID, ActionID: st.ActionID, Kind: "evidence", Detail: why})
		a.dropEvidence(id)
		releaseEvidence(id)
		return
	}
	a.logger.Info("resuming evidence upload", "id", id)
	go a.runEvidence(ctx, &st)
}

// collectEvidence produces the artifact, hashes it, and marks it staged.
func (a *Agent) collectEvidence(ctx context.Context, st *evidenceState) error {
	_, artifact := a.evidencePaths(st.Job.ID)
	part := artifact + ".part"
	_ = os.Remove(part)
	host, _ := os.Hostname()
	man := &proto.EvidenceManifest{AgentVersion: a.cfg.AgentVersion, OS: runtime.GOOS, Hostname: host,
		CollectedAt: time.Now().UTC().Format(time.RFC3339)}
	var name string
	err := evidenceRoom(part, 0)
	if err != nil {
		return err
	}
	job := st.Job
	switch job.Kind {
	case proto.EvidenceFiles:
		name, err = collectFiles(ctx, job, part, man)
	case proto.EvidenceDirectory:
		name, err = collectDirectoryEvidence(ctx, job, part, man)
	case proto.EvidenceMemory:
		name, err = dumpProcessMemory(ctx, job, part, man)
	case proto.EvidenceTriage:
		work := filepath.Join(a.evidenceDir(), job.ID+".work")
		name, err = collectTriage(ctx, job, part, work, man)
		_ = os.RemoveAll(work)
	default:
		err = fmt.Errorf("unknown evidence kind %q", job.Kind)
	}
	if err != nil {
		_ = os.Remove(part)
		return err
	}
	size, sum, err := hashArtifact(part)
	if err != nil {
		_ = os.Remove(part)
		return fmt.Errorf("hashing the artifact: %w", err)
	}
	if size > job.MaxBytes {
		_ = os.Remove(part)
		return fmt.Errorf("the artifact is %d bytes, more than the %d-byte cap", size, job.MaxBytes)
	}
	if err := os.Rename(part, artifact); err != nil {
		return err
	}
	st.Staged, st.Name, st.Size, st.SHA256, st.Manifest = true, name, size, sum, man
	return a.saveEvidenceState(st)
}

func hashArtifact(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// --- upload ----------------------------------------------------------

func (a *Agent) evidenceConn() *gonats.Conn {
	a.deployMu.Lock()
	defer a.deployMu.Unlock()
	return a.nc
}

// evidenceRequest sends one upload request. A transport error is returned
// as an error; a refusal comes back in the reply.
func (a *Agent) evidenceRequest(ctx context.Context, req proto.EvidenceUpload) (proto.EvidenceUploadReply, error) {
	nc := a.evidenceConn()
	if nc == nil || a.agentID == "" {
		return proto.EvidenceUploadReply{}, errors.New("not connected to the mustra server")
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return proto.EvidenceUploadReply{}, err
	}
	rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	msg, err := nc.RequestWithContext(rctx, bnats.Evidence(a.agentID), payload)
	if err != nil {
		return proto.EvidenceUploadReply{}, err
	}
	var reply proto.EvidenceUploadReply
	if err := json.Unmarshal(msg.Data, &reply); err != nil {
		return proto.EvidenceUploadReply{}, errors.New("malformed reply from the server")
	}
	return reply, nil
}

// evidenceWait is how long to wait after so many failures in a row. It is a
// variable so that a test does not take hours.
var evidenceWait = func(failures int) time.Duration {
	if failures >= evidenceAttempts {
		return 10 * time.Minute
	}
	return time.Duration(1<<min(failures, 6)) * time.Second
}

// uploadEvidence sends the staged artifact, however long the server is away,
// until it is taken, refused, or too old to keep.
func (a *Agent) uploadEvidence(ctx context.Context, st *evidenceState) error {
	_, artifact := a.evidencePaths(st.Job.ID)
	staged := time.Now()
	if fi, err := os.Stat(artifact); err == nil {
		staged = fi.ModTime()
	}
	failures := 0
	for {
		// Without a connection nothing was tried, so nothing failed.
		if nc := a.evidenceConn(); nc != nil && nc.IsConnected() {
			held := st.held
			err := inEvidenceSlot(ctx, func() error { return a.uploadOnce(ctx, st) })
			if err == nil || errors.Is(err, errEvidenceAbort) || ctx.Err() != nil {
				return err
			}
			if st.held > held {
				failures = 0
			}
			failures++
			if failures >= evidenceAttempts && time.Since(staged) > evidenceKeep {
				return err
			}
			a.logger.Info("evidence upload interrupted, will resume", "id", st.Job.ID, "attempt", failures, "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(evidenceWait(failures)):
		}
	}
}

// fitManifest returns man, or a copy with shorter lists when its JSON is over
// limit: the broker refuses a message over its maximum, and the evidence would
// never arrive.
func fitManifest(man *proto.EvidenceManifest, limit int64) *proto.EvidenceManifest {
	size := func(m *proto.EvidenceManifest) int64 {
		b, _ := json.Marshal(m)
		return int64(len(b))
	}
	if man == nil || size(man) <= limit {
		return man
	}
	cut := *man
	where := ""
	if man.Format == "zip" {
		where = " MUSTRA-MANIFEST.json in the archive has all of them."
	}
	for {
		cut.Files = man.Files[:len(cut.Files)/2]
		cut.Skipped = man.Skipped[:len(cut.Skipped)/2]
		cut.Regions = man.Regions[:len(cut.Regions)/2]
		cut.Notes = append(slices.Clip(man.Notes), fmt.Sprintf(
			"The lists here are shortened, not the evidence: %d of %d files, %d of %d left out and %d of %d memory regions are listed.%s",
			len(cut.Files), len(man.Files), len(cut.Skipped), len(man.Skipped), len(cut.Regions), len(man.Regions), where))
		if size(&cut) <= limit || len(cut.Files)+len(cut.Skipped)+len(cut.Regions) == 0 {
			return &cut
		}
	}
}

func (a *Agent) uploadOnce(ctx context.Context, st *evidenceState) error {
	man := st.Manifest
	if nc := a.evidenceConn(); nc != nil && nc.MaxPayload() > 0 {
		man = fitManifest(man, nc.MaxPayload()-evidenceEnvelope)
	}
	reply, err := a.evidenceRequest(ctx, proto.EvidenceUpload{Op: "begin", ID: st.Job.ID, Token: st.Job.Token,
		Name: st.Name, Size: st.Size, SHA256: st.SHA256, Manifest: man})
	if err != nil {
		return err
	}
	if !reply.OK {
		if reply.Abort {
			return fmt.Errorf("%w: %s", errEvidenceAbort, reply.Error)
		}
		return errors.New(reply.Error)
	}
	_, artifact := a.evidencePaths(st.Job.ID)
	f, err := os.Open(artifact)
	if err != nil {
		return fmt.Errorf("%w: the staged artifact is gone: %v", errEvidenceAbort, err)
	}
	defer f.Close()
	offset := reply.Offset
	buf := make([]byte, evidenceChunk)
	for offset < st.Size {
		if offset < 0 || offset > st.Size {
			return fmt.Errorf("%w: the server holds %d bytes of a %d-byte artifact", errEvidenceAbort, offset, st.Size)
		}
		n, err := f.ReadAt(buf, offset)
		if n == 0 && err != nil {
			return fmt.Errorf("reading the staged artifact: %w", err)
		}
		reply, err := a.evidenceRequest(ctx, proto.EvidenceUpload{Op: "chunk", ID: st.Job.ID, Token: st.Job.Token,
			Offset: offset, Data: buf[:n]})
		if err != nil {
			return err
		}
		if !reply.OK {
			if reply.Abort {
				return fmt.Errorf("%w: %s", errEvidenceAbort, reply.Error)
			}
			if reply.Offset != offset {
				// The server holds something else than assumed (a chunk whose
				// reply was lost): carry on from where it is.
				offset = reply.Offset
				continue
			}
			return errors.New(reply.Error)
		}
		offset = reply.Offset
		st.held = max(st.held, offset)
	}
	reply, err = a.evidenceRequest(ctx, proto.EvidenceUpload{Op: "finish", ID: st.Job.ID, Token: st.Job.Token})
	if err != nil {
		return err
	}
	if !reply.OK {
		if reply.Abort {
			return fmt.Errorf("%w: %s", errEvidenceAbort, reply.Error)
		}
		return errors.New(reply.Error)
	}
	return nil
}

// --- files and directories ------------------------------------------------

// hasGlob reports whether a path is a pattern rather than a name.
func hasGlob(p string) bool { return strings.ContainsAny(p, "*?[") }

// archiveName turns an endpoint path into a name inside the zip that keeps
// where it came from: /etc/passwd is etc/passwd, C:\Windows\x is C/Windows/x.
func archiveName(p string) string {
	p = filepath.ToSlash(filepath.Clean(p))
	if v := filepath.VolumeName(p); v != "" {
		p = strings.TrimSuffix(strings.TrimPrefix(v, `\\`), ":") + p[len(v):]
	}
	p = strings.TrimLeft(p, "/")
	parts := strings.Split(p, "/")
	out := parts[:0]
	for _, s := range parts {
		if s == "" || s == "." || s == ".." {
			continue
		}
		out = append(out, s)
	}
	return strings.Join(out, "/")
}

func fileEntry(path, name string, fi fs.FileInfo, size int64, sum string) proto.EvidenceFileEntry {
	return proto.EvidenceFileEntry{Path: path, Name: name, Size: size, SHA256: sum,
		ModTime: fi.ModTime().UTC().Format(time.RFC3339), Mode: fi.Mode().String()}
}

// evidenceZip writes files into a zip while keeping the manifest and the
// caps.
type evidenceZip struct {
	f        *os.File
	zw       *zip.Writer
	man      *proto.EvidenceManifest
	maxBytes int64
	maxFiles int
	total    int64
	count    int
	names    map[string]bool
}

func newEvidenceZip(dst string, man *proto.EvidenceManifest, maxBytes int64, maxFiles int) (*evidenceZip, error) {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if maxFiles <= 0 {
		maxFiles = evidenceDefaultMaxFiles
	}
	man.Format = "zip"
	return &evidenceZip{f: f, zw: zip.NewWriter(&evidenceWriter{to: f, dst: dst}), man: man, maxBytes: maxBytes, maxFiles: maxFiles, names: map[string]bool{}}, nil
}

// full reports whether the count cap is reached.
func (z *evidenceZip) full() bool { return z.count >= z.maxFiles }

func (z *evidenceZip) uniqueName(name string) string {
	if !z.names[name] {
		z.names[name] = true
		return name
	}
	for i := 2; ; i++ {
		n := fmt.Sprintf("%s.%d", name, i)
		if !z.names[n] {
			z.names[n] = true
			return n
		}
	}
}

// addFile copies one regular file in. It returns false with the reason it
// was left out; tail, when positive, keeps only the last tail bytes (a log
// bigger than a triage set should carry).
func (z *evidenceZip) addFile(ctx context.Context, path, name string, tail int64) (bool, string) {
	if ctx.Err() != nil {
		return false, "cancelled"
	}
	if z.full() {
		z.man.Truncated = true
		return false, fmt.Sprintf("the %d-file cap was reached", z.maxFiles)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return false, err.Error()
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		target, _ := os.Readlink(path)
		return false, "symbolic link to " + target + " (not followed)"
	}
	if !fi.Mode().IsRegular() {
		return false, "not a regular file (" + fi.Mode().Type().String() + ")"
	}
	if path == "/proc/kmsg" {
		return false, "reading it would take kernel messages from the system log"
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err.Error()
	}
	defer f.Close()
	size := fi.Size()
	note := ""
	// The files under /proc and some under /sys say 0 bytes whatever they
	// hold, so what an empty-looking file holds is found by reading it.
	unsized := size == 0
	if unsized {
		size = z.maxBytes - z.total
		_ = f.SetReadDeadline(time.Now().Add(evidenceUnsizedTime))
	}
	if tail > 0 && size > tail {
		if _, err := f.Seek(size-tail, io.SeekStart); err != nil {
			return false, err.Error()
		}
		note = fmt.Sprintf("last %d of %d bytes", tail, size)
		size = tail
	}
	if !unsized && z.total+size > z.maxBytes {
		z.man.Truncated = true
		return false, fmt.Sprintf("%d bytes would pass the %d-byte cap", size, z.maxBytes)
	}
	hdr := &zip.FileHeader{Name: z.uniqueName(name), Method: zip.Deflate, Modified: fi.ModTime()}
	w, err := z.zw.CreateHeader(hdr)
	if err != nil {
		return false, err.Error()
	}
	h := sha256.New()
	// A file that grows while it is read stops at the size it had: the cap
	// was checked against that.
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(f, size))
	if err != nil {
		z.man.Skipped = append(z.man.Skipped, proto.EvidenceSkip{Path: path, Reason: "read failed part way: " + err.Error()})
	}
	if unsized && n > 0 && n == size {
		z.man.Truncated = true
		note = "cut at the size cap"
	}
	z.total += n
	z.count++
	e := fileEntry(path, hdr.Name, fi, n, hex.EncodeToString(h.Sum(nil)))
	e.Source = note
	z.man.Files = append(z.man.Files, e)
	return true, ""
}

// addBytes adds generated content (a command's output, a collector's JSON).
func (z *evidenceZip) addBytes(name, source string, data []byte) {
	if z.total+int64(len(data)) > z.maxBytes {
		z.man.Truncated = true
		z.man.Skipped = append(z.man.Skipped, proto.EvidenceSkip{Path: name, Reason: "would pass the size cap"})
		return
	}
	hdr := &zip.FileHeader{Name: z.uniqueName(name), Method: zip.Deflate, Modified: time.Now()}
	w, err := z.zw.CreateHeader(hdr)
	if err != nil {
		z.man.Skipped = append(z.man.Skipped, proto.EvidenceSkip{Path: name, Reason: err.Error()})
		return
	}
	_, _ = w.Write(data)
	sum := sha256.Sum256(data)
	z.total += int64(len(data))
	z.man.Files = append(z.man.Files, proto.EvidenceFileEntry{Path: name, Name: hdr.Name, Size: int64(len(data)),
		SHA256: hex.EncodeToString(sum[:]), Source: source, ModTime: time.Now().UTC().Format(time.RFC3339)})
}

// close writes the manifest into the archive as its last entry, so the
// zip carries its own account of what is in it, and closes the file.
func (z *evidenceZip) close() error {
	sort.SliceStable(z.man.Skipped, func(i, j int) bool { return z.man.Skipped[i].Path < z.man.Skipped[j].Path })
	if b, err := json.MarshalIndent(z.man, "", "  "); err == nil {
		if w, err := z.zw.Create(z.uniqueName("MUSTRA-MANIFEST.json")); err == nil {
			_, _ = w.Write(b)
		}
	}
	if err := z.zw.Close(); err != nil {
		z.f.Close()
		return err
	}
	return z.f.Close()
}

func (z *evidenceZip) skip(path, reason string) {
	z.man.Skipped = append(z.man.Skipped, proto.EvidenceSkip{Path: path, Reason: reason})
}

// expandEvidencePaths resolves the files a "files" job names. A pattern
// that matches nothing, and a name that is not there, are reported.
//
// A pattern with ** is searched by walk, within the job's bounds.
func expandEvidencePaths(paths []string, walk *evidenceWalk) (files []string, skipped []proto.EvidenceSkip) {
	seen := map[string]bool{}
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		matches := []string{p}
		// A file that is there is meant by its name, even when that reads as
		// a pattern, such as "report[1].pdf".
		if _, err := os.Lstat(p); err != nil && hasGlob(p) {
			var m []string
			var err error
			if proto.RecursiveEvidencePattern(p, runtime.GOOS == "windows") {
				m, err = walk.find(p)
			} else {
				m, err = filepath.Glob(p)
			}
			if err != nil {
				skipped = append(skipped, proto.EvidenceSkip{Path: p, Reason: "bad pattern: " + err.Error()})
				continue
			}
			if len(m) == 0 {
				skipped = append(skipped, proto.EvidenceSkip{Path: p, Reason: "matched nothing"})
				continue
			}
			matches = m
		}
		for _, m := range matches {
			m = filepath.Clean(m)
			if !seen[m] {
				seen[m] = true
				files = append(files, m)
			}
		}
	}
	if n := walk.notes - evidenceMaxNotes; n > 0 {
		walk.skipped = append(walk.skipped, proto.EvidenceSkip{Path: "…", Reason: fmt.Sprintf("and %d more", n)})
	}
	return files, append(skipped, walk.skipped...)
}

// collectFiles: one file by name is uploaded as is; anything else is a zip.
func collectFiles(ctx context.Context, job proto.EvidenceJob, dst string, man *proto.EvidenceManifest) (string, error) {
	walk := newEvidenceWalk(ctx, job.MaxFiles, filepath.Dir(dst))
	files, skipped := expandEvidencePaths(job.Paths, walk)
	man.Truncated = man.Truncated || walk.truncated
	man.Skipped = append(man.Skipped, skipped...)
	if len(files) == 1 && len(job.Paths) == 1 && files[0] == filepath.Clean(strings.TrimSpace(job.Paths[0])) {
		return collectOneFile(files[0], dst, job.MaxBytes, man)
	}
	if len(files) == 0 {
		return "", errors.New("no file matched: " + describeSkips(man.Skipped))
	}
	z, err := newEvidenceZip(dst, man, job.MaxBytes, job.MaxFiles)
	if err != nil {
		return "", err
	}
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil && fi.IsDir() {
			z.skip(f, "is a directory; collect it as a directory")
			continue
		}
		if ok, why := z.addFile(ctx, f, archiveName(f), 0); !ok {
			z.skip(f, why)
		}
	}
	if err := z.close(); err != nil {
		return "", err
	}
	if len(man.Files) == 0 {
		return "", errors.New("nothing could be collected: " + describeSkips(man.Skipped))
	}
	return "files.zip", nil
}

func describeSkips(s []proto.EvidenceSkip) string {
	var parts []string
	for i, k := range s {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("and %d more", len(s)-5))
			break
		}
		parts = append(parts, k.Path+": "+k.Reason)
	}
	return strings.Join(parts, "; ")
}

func collectOneFile(path, dst string, maxBytes int64, man *proto.EvidenceManifest) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.IsDir() {
		return "", fmt.Errorf("%s is a directory; collect it as a directory", path)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > maxBytes {
		return "", fmt.Errorf("%s is %d bytes, more than the %d-byte cap", path, fi.Size(), maxBytes)
	}
	if err := evidenceRoom(dst, fi.Size()); err != nil {
		return "", err
	}
	in, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer in.Close()
	if fi.Size() == 0 {
		_ = in.SetReadDeadline(time.Now().Add(evidenceUnsizedTime))
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(&evidenceWriter{to: out, dst: dst}, h), io.LimitReader(in, maxBytes+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("%s grew past the %d-byte cap while it was read", path, maxBytes)
	}
	man.Format = "raw"
	man.Files = []proto.EvidenceFileEntry{fileEntry(path, filepath.Base(path), fi, n, hex.EncodeToString(h.Sum(nil)))}
	return safeArtifactName(filepath.Base(path)), nil
}

// safeArtifactName keeps a name usable as a download filename.
func safeArtifactName(n string) string {
	n = strings.Map(func(r rune) rune {
		if r < 0x20 || strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, n)
	if n == "" || n == "." || n == ".." {
		return "evidence.bin"
	}
	if len(n) > 120 {
		n = string(dropPartialRune([]byte(n[:120])))
	}
	return n
}

// collectDirectoryEvidence zips one directory tree without following links.
func collectDirectoryEvidence(ctx context.Context, job proto.EvidenceJob, dst string, man *proto.EvidenceManifest) (string, error) {
	root := throughLink(filepath.Clean(job.Paths[0]))
	z, err := newEvidenceZip(dst, man, job.MaxBytes, job.MaxFiles)
	if err != nil {
		return "", err
	}
	stop := errors.New("cap reached")
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			z.skip(path, err.Error())
			if d != nil && d.IsDir() && path != root {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if z.full() {
			z.man.Truncated = true
			z.skip(path, fmt.Sprintf("the %d-file cap was reached; this and everything after it were left out", z.maxFiles))
			return stop
		}
		if ok, why := z.addFile(ctx, path, archiveName(path), 0); !ok {
			z.skip(path, why)
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, stop) {
		z.close()
		return "", walkErr
	}
	if err := z.close(); err != nil {
		return "", err
	}
	if len(man.Files) == 0 {
		return "", errors.New("nothing in " + root + " could be collected: " + describeSkips(man.Skipped))
	}
	return safeArtifactName(filepath.Base(root)) + ".zip", nil
}
