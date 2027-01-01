//go:build !windows

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

func installForTest(t *testing.T, id string, job proto.CertJob) (string, error) {
	t.Helper()
	csr, err := certCSR(proto.CertJob{RequestID: id, Names: []string{"a.example"}})
	if err != nil {
		t.Fatal(err)
	}
	job.RequestID, job.CertPEM = id, signCSR(t, csr)
	return certInstall(context.Background(), job)
}

func readForTest(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFailedFirstCertificateLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "new", "site.crt"), filepath.Join(dir, "new", "site.key")
	out, err := installForTest(t, "first", proto.CertJob{CertPath: cert, KeyPath: key, ReloadCmd: "exit 3"})
	if err == nil {
		t.Fatal("a failed reload must fail the install")
	}
	if strings.Contains(err.Error(), "restored") || !strings.Contains(err.Error(), "no certificate before") || strings.Contains(out, "backup") {
		t.Errorf("there was nothing to restore: %v / %s", err, out)
	}
	if left, _ := os.ReadDir(filepath.Dir(cert)); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestCertificateBehindLinks(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "archive"), 0o755)
	os.MkdirAll(filepath.Join(dir, "live"), 0o755)
	real := filepath.Join(dir, "archive", "cert3.pem")
	os.WriteFile(real, []byte("old"), 0o640)
	os.Symlink("../archive/cert3.pem", filepath.Join(dir, "live", "cert.pem"))
	link := filepath.Join(dir, "site.pem")
	os.Symlink(filepath.Join(dir, "live", "cert.pem"), link)

	stillLinks := func() {
		t.Helper()
		for _, l := range []string{link, filepath.Join(dir, "live", "cert.pem")} {
			if fi, err := os.Lstat(l); err != nil || fi.Mode()&os.ModeSymlink == 0 {
				t.Errorf("%s is no longer a link", l)
			}
		}
	}
	if _, err := installForTest(t, "l1", proto.CertJob{CertPath: link, ReloadCmd: "exit 3"}); err == nil || !strings.Contains(err.Error(), "the previous certificate was restored") {
		t.Fatalf("error %v", err)
	}
	stillLinks()
	if readForTest(t, real) != "old" {
		t.Error("the previous certificate was not restored")
	}
	if _, err := installForTest(t, "l2", proto.CertJob{CertPath: link}); err != nil {
		t.Fatal(err)
	}
	stillLinks()
	if !strings.Contains(readForTest(t, real), "BEGIN CERTIFICATE") {
		t.Error("the file behind the link was not changed")
	}
	if st, _ := os.Stat(real); st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
}

// Certificate and key named separately, both leading to one file: it must end
// up with both.
func TestCertificateAndKeyInOneFileThroughLinks(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "both.pem")
	os.WriteFile(real, []byte("old"), 0o600)
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.Symlink("both.pem", cert)
	os.Symlink("both.pem", key)
	if _, err := installForTest(t, "both", proto.CertJob{CertPath: cert, KeyPath: key}); err != nil {
		t.Fatal(err)
	}
	if got := readForTest(t, real); !strings.Contains(got, "BEGIN CERTIFICATE") || !strings.Contains(got, "PRIVATE KEY") {
		t.Errorf("got %s", got)
	}
}

func TestLinksThatAreNotFollowed(t *testing.T) {
	dir := t.TempDir()
	dangling, loop, folder := filepath.Join(dir, "dangling"), filepath.Join(dir, "loop"), filepath.Join(dir, "folder")
	os.Symlink("nowhere", dangling)
	os.Symlink("loop", loop)
	os.Symlink(dir, folder)
	for _, p := range []string{dangling, loop, folder, filepath.Join(dir, "missing")} {
		if got := behindLink(p); got != p {
			t.Errorf("%s: %s", p, got)
		}
	}
	// What a dangling link was comes back with the rest.
	f, err := replaceFile(dangling, func([]byte) ([]byte, error) { return []byte("x"), nil }, 0o600, "s")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.undo(); err != nil {
		t.Fatal(err)
	}
	if to, _ := os.Readlink(dangling); to != "nowhere" {
		t.Errorf("link to %q", to)
	}
	if os.Geteuid() != 0 {
		return
	}
	target, link := filepath.Join(dir, "shadow"), filepath.Join(dir, "planted")
	os.WriteFile(target, []byte("root's"), 0o600)
	os.Symlink("shadow", link)
	os.Lchown(link, 1000, 1000)
	if got := behindLink(link); got != link {
		t.Errorf("followed another user's link to root's file: %s", got)
	}
	os.Chown(target, 1000, 1000)
	if got := behindLink(link); got != filepath.Join(dir, "shadow") {
		t.Errorf("a user's link to their own file: %s", got)
	}
}

func TestSecretWriteUndo(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.env")
	_, err := secretWrite(context.Background(), proto.SecretWriteJob{Path: path, Content: "s", ReloadCmd: "exit 3"})
	if err == nil || strings.Contains(err.Error(), "put back") || !strings.Contains(err.Error(), "no file before") {
		t.Errorf("error %v", err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("the new file stayed after the failure")
	}

	os.WriteFile(path, []byte("KEY=old\n"), 0o644)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := secretWrite(context.Background(), proto.SecretWriteJob{Path: path, Key: "KEY", Content: "new", ReloadCmd: "exit 3"}); err == nil {
		t.Error("a failed reload must fail")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o644 {
		t.Errorf("the file came back with mode %v, so its application cannot read it", st.Mode().Perm())
	}
	if got := readForTest(t, path); got != "KEY=old\n" {
		t.Errorf("got %q", got)
	}
}

// Whoever owns the folder can guess the backup's name and make it a link to a
// file only root may write.
func TestBackupIsNotWrittenThroughALink(t *testing.T) {
	dir := t.TempDir()
	path, victim := filepath.Join(dir, "tls.pem"), filepath.Join(dir, "victim")
	os.WriteFile(path, []byte("chosen by the attacker"), 0o600)
	os.WriteFile(victim, []byte("root's"), 0o600)
	os.Symlink("victim", path+".mustra-bak-s")
	f, err := replaceFile(path, func([]byte) ([]byte, error) { return []byte("new"), nil }, 0o600, "s")
	if err != nil {
		t.Fatal(err)
	}
	if got := readForTest(t, victim); got != "root's" {
		t.Errorf("the file behind the link now holds %q", got)
	}
	if got := readForTest(t, f.backup); got != "chosen by the attacker" || f.backup != path+".mustra-bak-s-2" {
		t.Errorf("backup %s holds %q", f.backup, got)
	}
}

// Every renewal left another copy of the old private key beside the file, and
// nothing ever removed one.
func TestOnlyTheNewestBackupStays(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "site.pem")
	write := func(name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := []string{"site.pem.mustra-bak-20260101T000000Z", "site.pem.mustra-bak-20260401T000000Z-2"}
	notOurs := []string{"site.pem.mustra-bak-20260101", "site.pem.mustra-bak-20260101T000000Z.orig", "site.pem.bak",
		"other.pem.mustra-bak-20260101T000000Z", "site.pem.mustra-bak-29990101T000000Z"}
	for _, name := range append(append([]string{"site.pem"}, old...), notOurs...) {
		write(name)
	}
	if err := os.Mkdir(filepath.Join(dir, "site.pem.mustra-bak-20260102T000000Z"), 0o700); err != nil {
		t.Fatal(err)
	}
	names := func() string {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, e := range entries {
			b.WriteString(e.Name() + "\n")
		}
		return b.String()
	}

	// One that fails is undone with its own backup, and removes nothing.
	before := names()
	if _, err := installForTest(t, "b1", proto.CertJob{CertPath: cert, ReloadCmd: "exit 3"}); err == nil {
		t.Fatal("a failed reload must fail the install")
	}
	if names() != before {
		t.Errorf("a failed install left:\n%s", names())
	}
	out, err := installForTest(t, "b2", proto.CertJob{CertPath: cert})
	if err != nil {
		t.Fatal(err)
	}
	_, stamp, _ := strings.Cut(out, "*.mustra-bak-")
	stamp, _, _ = strings.Cut(stamp, ")")
	after := names()
	if !strings.Contains(after, "site.pem.mustra-bak-"+stamp+"\n") {
		t.Errorf("the backup of this install is gone:\n%s", after)
	}
	for _, name := range old {
		if strings.Contains(after, name+"\n") {
			t.Errorf("%s is still there", name)
		}
	}
	for _, name := range append(notOurs, "site.pem.mustra-bak-20260102T000000Z") {
		if !strings.Contains(after, name+"\n") {
			t.Errorf("%s was removed", name)
		}
	}

	env := filepath.Join(dir, "app.env")
	write("app.env")
	write("app.env.mustra-bak-20260101T000000Z")
	if _, err := secretWrite(context.Background(), proto.SecretWriteJob{Path: env, Content: "new"}); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(env + ".mustra-bak-*"); len(left) != 1 || strings.Contains(left[0], "20260101") {
		t.Errorf("credential backups: %v", left)
	}
}

// The new file can hold a private key: it does not stay when it cannot take
// its place.
func TestAFileThatCannotBePutInPlaceIsRemoved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.key")
	if err := os.MkdirAll(filepath.Join(path, "in the way"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeLike(path, []byte("key"), 0o600, nil); err == nil {
		t.Fatal("replaced a folder")
	}
	left, err := filepath.Glob(filepath.Join(dir, ".mustra-cert-*"))
	if err != nil || len(left) > 0 {
		t.Errorf("left behind: %v %v", left, err)
	}
}
