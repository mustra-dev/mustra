package agent

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestArchiveNameKeepsOriginAndCannotEscape(t *testing.T) {
	for in, want := range map[string]string{
		"/etc/passwd":          "etc/passwd",
		"/var/../etc/shadow":   "etc/shadow",
		"relative/../../x":     "x",
		"/a/./b//c":            "a/b/c",
		"/":                    "",
		"/tmp/.x/miner.config": "tmp/.x/miner.config",
	} {
		if got := archiveName(in); got != want {
			t.Errorf("archiveName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSafeArtifactName(t *testing.T) {
	for in, want := range map[string]string{"..": "evidence.bin", "": "evidence.bin", `a/b\c:d`: "a_b_c_d", "ok.core": "ok.core"} {
		if got := safeArtifactName(in); got != want {
			t.Errorf("safeArtifactName(%q) = %q, want %q", in, got, want)
		}
	}
	for pad := range 4 {
		in := strings.Repeat("x", pad) + strings.Repeat("報告", 40)
		if got := safeArtifactName(in); !utf8.ValidString(got) || !strings.HasPrefix(in, got) || len(got) > 120 || len(got) < 118 {
			t.Errorf("cut to %q (%d bytes)", got, len(got))
		}
	}
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestCollectOneFileIsRawAndHashed(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "note.txt")
	data := []byte("evidence\n")
	os.WriteFile(src, data, 0o600)
	man := &proto.EvidenceManifest{}
	name, err := collectFiles(context.Background(), proto.EvidenceJob{Paths: []string{src}, MaxBytes: 1 << 20}, filepath.Join(dir, "out"), man)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "out"))
	if name != "note.txt" || man.Format != "raw" || string(got) != string(data) || man.Files[0].SHA256 != sum(data) {
		t.Fatalf("name %q format %q manifest %+v", name, man.Format, man.Files)
	}
}

func TestCollectOneFileOverCapFails(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "big")
	os.WriteFile(src, make([]byte, 2048), 0o600)
	_, err := collectFiles(context.Background(), proto.EvidenceJob{Paths: []string{src}, MaxBytes: 1024}, filepath.Join(dir, "out"), &proto.EvidenceManifest{})
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("want a cap error, got %v", err)
	}
}

func readZip(t *testing.T, path string) map[string][]byte {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		out[f.Name] = b
	}
	return out
}

func TestCollectDirectoryCapsSkipsLinksAndCarriesManifest(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "case")
	os.MkdirAll(filepath.Join(root, "sub"), 0o700)
	os.WriteFile(filepath.Join(root, "a.txt"), []byte("aaa"), 0o600)
	os.WriteFile(filepath.Join(root, "sub", "b.txt"), []byte("bbb"), 0o600)
	os.WriteFile(filepath.Join(root, "huge.bin"), make([]byte, 4096), 0o600)
	// Windows needs a privilege to make links; test the rest without one.
	linked := os.Symlink("/etc/passwd", filepath.Join(root, "link")) == nil
	man := &proto.EvidenceManifest{}
	out := filepath.Join(dir, "out.zip")
	name, err := collectDirectoryEvidence(context.Background(), proto.EvidenceJob{Paths: []string{root}, MaxBytes: 1024}, out, man)
	if err != nil {
		t.Fatal(err)
	}
	if name != "case.zip" || !man.Truncated {
		t.Fatalf("name %q truncated %v", name, man.Truncated)
	}
	files := readZip(t, out)
	if string(files[archiveName(filepath.Join(root, "sub", "b.txt"))]) != "bbb" {
		t.Errorf("nested file missing: %v", keys(files))
	}
	if _, ok := files[archiveName(filepath.Join(root, "huge.bin"))]; ok {
		t.Error("a file over the cap was included")
	}
	if _, ok := files[archiveName(filepath.Join(root, "link"))]; ok {
		t.Error("a symbolic link was followed")
	}
	var embedded proto.EvidenceManifest
	if err := json.Unmarshal(files["MUSTRA-MANIFEST.json"], &embedded); err != nil || len(embedded.Files) != 2 {
		t.Fatalf("embedded manifest: %v %+v", err, embedded.Files)
	}
	reasons := map[string]string{}
	for _, s := range man.Skipped {
		reasons[filepath.Base(s.Path)] = s.Reason
	}
	if (linked && !strings.Contains(reasons["link"], "not followed")) || !strings.Contains(reasons["huge.bin"], "cap") {
		t.Errorf("skip reasons: %v", reasons)
	}
}

func TestCollectFilesGlobAndMissing(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "x1.log"), []byte("1"), 0o600)
	os.WriteFile(filepath.Join(dir, "x2.log"), []byte("2"), 0o600)
	man := &proto.EvidenceManifest{}
	out := filepath.Join(dir, "out.zip")
	_, err := collectFiles(context.Background(), proto.EvidenceJob{Paths: []string{filepath.Join(dir, "*.log"), filepath.Join(dir, "nope")}, MaxBytes: 1 << 20}, out, man)
	if err != nil {
		t.Fatal(err)
	}
	if man.Format != "zip" || len(man.Files) != 2 {
		t.Fatalf("format %q files %d", man.Format, len(man.Files))
	}
	if len(man.Skipped) != 1 || filepath.Base(man.Skipped[0].Path) != "nope" {
		t.Errorf("skipped %+v", man.Skipped)
	}
}

func TestConfirmProcessRefusesReusedPID(t *testing.T) {
	if _, err := confirmProcess(int32(os.Getpid()), "anything"); err == nil {
		t.Error("dumping the agent itself was allowed")
	}
	// The test runner's parent exists on every OS; PID 1 does not on Windows.
	parent := int32(os.Getppid())
	if _, err := confirmProcess(parent, ""); err == nil {
		t.Error("no expected name was accepted")
	}
	if _, err := confirmProcess(parent, "definitely-not-a-real-name-xyz"); err == nil || !strings.Contains(err.Error(), "reused") {
		t.Errorf("a wrong name: %v", err)
	}
}

func TestStartEvidenceValidates(t *testing.T) {
	a := &Agent{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{DataDir: filepath.Join(t.TempDir(), "agent.db")}}
	good := proto.EvidenceJob{ID: "ev-0123456789abcdef0123456789abcdef", Token: strings.Repeat("a", 64), Kind: proto.EvidenceTriage, MaxBytes: 1 << 20}
	for name, mut := range map[string]func(j *proto.EvidenceJob){
		"bad id":      func(j *proto.EvidenceJob) { j.ID = "../../etc" },
		"short token": func(j *proto.EvidenceJob) { j.Token = "x" },
		"no cap":      func(j *proto.EvidenceJob) { j.MaxBytes = 0 },
		"bad kind":    func(j *proto.EvidenceJob) { j.Kind = "shell" },
		"dir is file": func(j *proto.EvidenceJob) { j.Kind = proto.EvidenceDirectory; j.Paths = []string{"/etc/hostname"} },
		"reused pid":  func(j *proto.EvidenceJob) { j.Kind = proto.EvidenceMemory; j.PID = 1; j.ProcessName = "not-init-xyz" },
	} {
		j := good
		mut(&j)
		if res := a.startEvidence(context.Background(), proto.AgentCommand{Cmd: "collect_evidence", Evidence: &j}); res.OK {
			t.Errorf("%s: accepted", name)
		}
	}
}

func keys(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// An upload that a restart cut off is resumed by the next start. A second
// restart used to end it as failed and delete the evidence, which cannot be
// collected again.
func TestAStopDuringAResumedUploadKeepsTheEvidence(t *testing.T) {
	dir := t.TempDir()
	a := &Agent{cfg: Config{DataDir: filepath.Join(dir, "agent.db")}, logger: slog.New(slog.DiscardHandler), agentID: "agt-1"}
	id := "ev-0123456789abcdef"
	st := evidenceState{Job: proto.EvidenceJob{ID: id, Kind: proto.EvidenceMemory, Token: strings.Repeat("t", 32)}, Staged: true, Name: "x.core", Size: 4}
	if err := os.MkdirAll(a.evidenceDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	statePath, artifact := a.evidencePaths(id)
	if err := os.WriteFile(artifact, []byte("dump"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.saveEvidenceState(&st); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	a.resumeEvidence(ctx) // no connection: it keeps trying
	time.Sleep(200 * time.Millisecond)
	cancel()
	for i := 0; ; i++ {
		evidenceMu.Lock()
		running := evidenceRunning[id]
		evidenceMu.Unlock()
		if !running {
			break
		}
		if i == 100 {
			t.Fatal("the upload did not stop")
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, p := range []string{statePath, artifact} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("gone after the stop: %v", err)
		}
	}
}

// Run again in the same process, the agent takes over an upload that its
// previous run has not let go of yet, and leaves one alone that has finished.
func TestAnUploadIsTakenOverFromTheRunBefore(t *testing.T) {
	a := &Agent{cfg: Config{DataDir: filepath.Join(t.TempDir(), "agent.db")}, logger: slog.New(slog.DiscardHandler), agentID: "agt-1"}
	if err := os.MkdirAll(a.evidenceDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	ids := []string{"ev-takeover-continues", "ev-takeover-finished"}
	for _, id := range ids {
		st := evidenceState{Job: proto.EvidenceJob{ID: id, Kind: proto.EvidenceMemory, Token: strings.Repeat("t", 32)}, Staged: true, Name: "x.core", Size: 4}
		if err := a.saveEvidenceState(&st); err != nil {
			t.Fatal(err)
		}
		if !claimEvidence(id) {
			t.Fatal("claimed already")
		}
	}
	running := func(id string) bool {
		evidenceMu.Lock()
		defer evidenceMu.Unlock()
		return evidenceRunning[id]
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a.resumeEvidence(ctx)
	a.dropEvidence(ids[1])
	for _, id := range ids {
		releaseEvidence(id)
	}
	time.Sleep(3 * evidenceClaimPoll)
	if !running(ids[0]) {
		t.Error("nobody carries on with the upload")
	}
	if running(ids[1]) {
		t.Error("a finished collection was started again")
	}
	cancel()
	for i := 0; running(ids[0]); i++ {
		if i == 100 {
			t.Fatal("the upload did not stop")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Over the limit, a log keeps its newest entries: the incident is there.
func TestTriageLogKeepsItsNewestLines(t *testing.T) {
	var b tailBuffer
	b.max = 100
	for i := range 1000 {
		n, err := b.Write([]byte("line " + strconv.Itoa(i) + "\n"))
		if err != nil || n == 0 {
			t.Fatal(n, err)
		}
	}
	got := string(b.Bytes())
	if !b.overflow || !strings.HasSuffix(got, "line 998\nline 999\n") || !strings.HasPrefix(got, "line ") || len(got) > 100 {
		t.Errorf("kept %q", got)
	}
	b = tailBuffer{max: 10}
	b.Write([]byte("a\nb\n"))
	if got := string(b.Bytes()); got != "a\nb\n" || b.overflow {
		t.Errorf("short output: %q %v", got, b.overflow)
	}
	b.Write([]byte(strings.Repeat("x", 50) + "\nlast\n"))
	if got := string(b.Bytes()); got != "last\n" || !b.overflow {
		t.Errorf("one write over the limit: %q %v", got, b.overflow)
	}
}

func TestTriageCommandSaysWhatItCut(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("runs sh")
	}
	for _, newest := range []bool{true, false} {
		dir := t.TempDir()
		man := &proto.EvidenceManifest{}
		z, err := newEvidenceZip(filepath.Join(dir, "out.zip"), man, 1<<30, 10)
		if err != nil {
			t.Fatal(err)
		}
		runTriageCommand(context.Background(), z, dir, 0, triageCommand{Name: "journal", Newest: newest,
			Args: []string{"sh", "-c", "echo oldest; head -c 34000000 /dev/zero | tr '\\0' 'x' | fold -w 99; echo; echo newest"}})
		if err := z.close(); err != nil {
			t.Fatal(err)
		}
		out := string(readZip(t, filepath.Join(dir, "out.zip"))["commands/journal.txt"])
		if strings.Contains(out, "\nnewest\n") != newest || strings.Contains(out, "oldest\n") == newest || !strings.Contains(out, "cut at the triage limit") {
			t.Errorf("newest %v: %d bytes, starts %.60q", newest, len(out), out)
		}
		if len(man.Notes) != 1 || !strings.Contains(man.Notes[0], "journal") {
			t.Errorf("newest %v: the manifest does not say it was cut: %v", newest, man.Notes)
		}
	}
}

// The files under /proc say 0 bytes whatever they hold.
func TestCollectFilesReadsFilesWithoutASize(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.log")
	os.WriteFile(empty, nil, 0o600)
	want, err := os.ReadFile("/proc/self/cmdline")
	if err != nil || len(want) == 0 {
		t.Fatal(err)
	}
	man := &proto.EvidenceManifest{}
	out := filepath.Join(dir, "out.zip")
	if _, err := collectFiles(context.Background(), proto.EvidenceJob{Paths: []string{"/proc/self/cmdline", empty, "/proc/kmsg"}, MaxBytes: 1 << 20}, out, man); err != nil {
		t.Fatal(err)
	}
	files := readZip(t, out)
	if string(files["proc/self/cmdline"]) != string(want) || man.Truncated {
		t.Errorf("collected %q, want %q", files["proc/self/cmdline"], want)
	}
	if got, ok := files[archiveName(empty)]; !ok || len(got) != 0 {
		t.Errorf("the empty file: %q %v", got, ok)
	}
	if _, ok := files["proc/kmsg"]; ok {
		t.Error("/proc/kmsg was read")
	}
	// The cap holds for them too.
	man = &proto.EvidenceManifest{}
	os.Remove(out)
	if _, err := collectFiles(context.Background(), proto.EvidenceJob{Paths: []string{"/proc/self/cmdline", "/proc/self/environ"}, MaxBytes: 5}, out, man); err != nil {
		t.Fatal(err)
	}
	if got := readZip(t, out)["proc/self/cmdline"]; string(got) != string(want[:5]) || !man.Truncated {
		t.Errorf("with a 5-byte cap: %q truncated %v", got, man.Truncated)
	}
}
