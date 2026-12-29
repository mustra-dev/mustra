package ansiblebundle

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name, data string
	mode       int64
	typ        byte
	link       string
}

func tgz(t testing.TB, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Mode: e.mode, Size: int64(len(e.data)), Typeflag: e.typ, Linkname: e.link}
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := tw.Write([]byte(e.data)); err != nil {
				t.Fatal(err)
			}
		}
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func zipped(t testing.TB, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		h.SetMode(os.FileMode(e.mode))
		if e.typ == tar.TypeSymlink {
			h.SetMode(os.ModeSymlink | 0o777)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.data)); err != nil {
			t.Fatal(err)
		}
	}
	zw.Close()
	return buf.Bytes()
}

// The same files give the same archive whatever they came in, and unpack to
// what was put in.
func TestCanonicalArchive(t *testing.T) {
	role := entry{name: "roles/web/tasks/main.yml", data: "- debug:\n", mode: 0o644}
	script := entry{name: "files/run.sh", data: "#!/bin/sh\n", mode: 0o755}
	junk := entry{name: "__MACOSX/x", data: "junk", mode: 0o644}
	wrap := func(e entry) entry { e.name = "site-main/" + e.name; return e }
	var first []byte
	for name, archive := range map[string][]byte{
		"tar.gz":          tgz(t, role, script),
		"another order":   tgz(t, script, entry{name: "files", mode: 0o755, typ: tar.TypeDir}, role),
		"zip":             zipped(t, junk, script, role),
		"./ in front":     tgz(t, entry{name: "./" + role.name, data: role.data, mode: 0o600}, script),
		"an outer folder": zipped(t, wrap(role), wrap(script), entry{name: "site-main/.git/config", data: "x", mode: 0o644}),
	} {
		files, err := Read(archive)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		packed, err := Pack(files)
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = packed
		}
		if !bytes.Equal(first, packed) {
			t.Errorf("%s: a different archive from the same files", name)
		}
	}
	dir := t.TempDir()
	if err := Unpack(first, dir); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "roles", "web", "tasks", "main.yml")); err != nil || string(b) != role.data {
		t.Fatalf("unpacked role: %q, %v", b, err)
	}
}

func TestReadRefuses(t *testing.T) {
	ok := entry{name: "roles/a/tasks/main.yml", data: "x", mode: 0o644}
	many := make([]entry, MaxFiles+1)
	for i := range many {
		many[i] = entry{name: "files/" + strings.Repeat("a", i%200+1) + string(rune('a'+i/200)), mode: 0o644}
	}
	for name, c := range map[string]struct {
		archive []byte
		want    string
	}{
		"not an archive":    {[]byte("hello"), "not a .zip"},
		"empty":             {tgz(t), "no files"},
		"cut short":         {tgz(t, ok)[:40], "damaged"},
		"parent folder":     {tgz(t, ok, entry{name: "../evil", data: "x"}), "does not stay inside"},
		"parent in between": {zipped(t, ok, entry{name: "roles/../../evil", data: "x"}), "does not stay inside"},
		"absolute":          {tgz(t, ok, entry{name: "/etc/cron.d/x", data: "x"}), "does not stay inside"},
		"backslash":         {tgz(t, ok, entry{name: `roles\x`, data: "x"}), "not a usable"},
		"symlink":           {tgz(t, ok, entry{name: "files/l", typ: tar.TypeSymlink, link: "/etc/shadow"}), "link"},
		"zip symlink":       {zipped(t, ok, entry{name: "files/l", typ: tar.TypeSymlink, data: "/etc/shadow"}), "link"},
		"hard link":         {tgz(t, ok, entry{name: "files/l", typ: tar.TypeLink, link: "/etc/shadow"}), "link"},
		"twice":             {tgz(t, ok, ok), "twice"},
		"twice but case":    {tgz(t, ok, entry{name: "Roles/a/tasks/main.yml", data: "y"}), "twice"},
		"file and folder":   {tgz(t, ok, entry{name: "roles/a", data: "y"}), "both"},
		"our playbook":      {tgz(t, ok, entry{name: PlaybookName, data: "y"}), "rename"},
		"too many":          {tgz(t, many...), "more than"},
		"a bomb":            {tgz(t, entry{name: "files/big", data: strings.Repeat("\x00", MaxUnpacked+1)}), "larger than"},
	} {
		dir := t.TempDir()
		if _, err := Read(c.archive); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, c.want)
		}
		if err := Unpack(c.archive, dir); err == nil {
			t.Errorf("%s: unpacked", name)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s: left files behind", name)
		}
	}
}

func FuzzRead(f *testing.F) {
	f.Add(tgz(f, entry{name: "roles/a/tasks/main.yml", data: "x", mode: 0o644}))
	f.Add(zipped(f, entry{name: "files/a", data: "x", mode: 0o755}))
	f.Fuzz(func(t *testing.T, b []byte) {
		files, err := Read(b)
		if err != nil {
			return
		}
		for _, x := range files {
			if !filepath.IsLocal(filepath.FromSlash(x.Path)) {
				t.Fatalf("path %q", x.Path)
			}
		}
		packed, err := Pack(files)
		if err != nil {
			return
		}
		// What the server stores, the agent must be able to read, unchanged.
		again, err := Read(packed)
		if err != nil || len(again) != len(files) {
			t.Fatalf("canonical archive: %d files of %d, %v", len(again), len(files), err)
		}
	})
}
