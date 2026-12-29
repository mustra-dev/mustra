//go:build linux || darwin

package agent

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestRestoredFileHasItsAttributes(t *testing.T) {
	kept, home := fileActionDirs(t)
	path := filepath.Join(home, "a.txt")
	putFile(t, path, "secret")
	want := map[string][]byte{"user.origin": []byte("a\x00download"), "user.empty": {}}
	if runtime.GOOS == "darwin" {
		want["com.apple.quarantine"] = []byte("0083;00000000;Safari;")
	} else {
		// An access list that lets one more user read: owner, that user,
		// group, mask, others.
		acl := binary.LittleEndian.AppendUint32(nil, 2)
		for _, e := range [][3]uint32{{1, 6, 0xffffffff}, {2, 4, 12345}, {4, 4, 0xffffffff}, {16, 4, 0xffffffff}, {32, 0, 0xffffffff}} {
			acl = binary.LittleEndian.AppendUint16(acl, uint16(e[0]))
			acl = binary.LittleEndian.AppendUint16(acl, uint16(e[1]))
			acl = binary.LittleEndian.AppendUint32(acl, e[2])
		}
		want["system.posix_acl_access"] = acl
	}
	for name, value := range want {
		if err := unix.Setxattr(path, name, value, 0); err == unix.ENOTSUP {
			t.Skipf("no %s on this file system", name)
		} else if err != nil {
			t.Fatal(name, err)
		}
	}
	job := proto.RevealFileJob{Op: proto.RevealFileQuarantine, ID: revealTestID, Path: path, SHA256: revealSum([]byte("secret"))}
	if _, err := revealFile(kept, job); err != nil {
		t.Fatal(err)
	}
	job.Op = proto.RevealFileRestore
	detail, err := revealFile(kept, job)
	if err != nil || strings.Contains(detail, "could not") {
		t.Fatal(detail, err)
	}
	for name, value := range want {
		got := make([]byte, 256)
		n, err := unix.Getxattr(path, name, got)
		if err != nil || !bytes.Equal(got[:n], value) {
			t.Errorf("%s: %q %v, want %q", name, got[:max(n, 0)], err, value)
		}
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("%v %v", fi, err)
	}

	// More than is kept: the file still goes and comes back, and the operator
	// is told what is missing.
	for i := range maxRevealAttrs + 1 {
		if err := unix.Setxattr(path, "user."+strings.Repeat("x", i+1), []byte("1"), 0); err != nil {
			t.Skip(err)
		}
	}
	job.Op = proto.RevealFileQuarantine
	if _, err := revealFile(kept, job); err != nil {
		t.Fatal(err)
	}
	job.Op = proto.RevealFileRestore
	if detail, err := revealFile(kept, job); err != nil || !strings.Contains(detail, "could not be put back") {
		t.Errorf("%q %v", detail, err)
	}
}

func TestExtraRightsDoNotComeBack(t *testing.T) {
	for _, name := range []string{"security.capability", "trusted.overlay.opaque", "com.apple.system.Security"} {
		if runtime.GOOS == "darwin" == strings.HasPrefix(name, "com.apple.") && keepRevealAttr(name) {
			t.Errorf("%s is put back", name)
		}
	}
}
