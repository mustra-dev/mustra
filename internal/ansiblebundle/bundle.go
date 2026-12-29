// Package ansiblebundle handles the files an Ansible Enforce policy ships
// next to its playbook: roles, templates, files, collections. The server
// turns an uploaded archive into one canonical form, and the agent unpacks
// only that form, so both sides apply the same rules to every path.
package ansiblebundle

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxArchive bounds the upload and the canonical archive.
	MaxArchive = 4 << 20
	// MaxUnpacked bounds the files together, and MaxFiles their number.
	MaxUnpacked = 16 << 20
	MaxFiles    = 2000
	maxPath     = 300
	maxDepth    = 20
	// PlaybookName is what the agent names the policy's own playbook, next
	// to which a bundle is unpacked.
	PlaybookName = "mustra-playbook.yml"
)

// File is one file of a bundle. Path is relative, with forward slashes.
type File struct {
	Path string
	Exec bool
	Data []byte
}

// known are the names Ansible looks for next to a playbook. A single folder
// around them, as an archive of a repository has, is taken off.
var known = []string{"roles", "templates", "files", "tasks", "handlers", "vars", "collections", "library", "module_utils",
	"filter_plugins", "lookup_plugins", "action_plugins", "test_plugins", "group_vars", "host_vars"}

// Read takes a .zip, .tar or .tar.gz apart, told by content.
func Read(archive []byte) ([]File, error) {
	if len(archive) > MaxArchive {
		return nil, fmt.Errorf("the archive is larger than %d MiB", MaxArchive>>20)
	}
	var files []File
	var err error
	switch {
	case bytes.HasPrefix(archive, []byte("PK\x03\x04")):
		files, err = readZip(archive)
	case bytes.HasPrefix(archive, []byte{0x1f, 0x8b}):
		var zr *gzip.Reader
		if zr, err = gzip.NewReader(bytes.NewReader(archive)); err == nil {
			files, err = readTar(zr)
		}
	case len(archive) > 262 && string(archive[257:262]) == "ustar":
		files, err = readTar(bytes.NewReader(archive))
	default:
		return nil, errors.New("this is not a .zip, .tar or .tar.gz archive")
	}
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("the archive holds no files")
	}
	files = unwrap(files)
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	isFile := map[string]bool{}
	for _, f := range files {
		// Compared without case, so that no two of them share a file on a
		// file system that ignores it.
		key := strings.ToLower(f.Path)
		if isFile[key] {
			return nil, fmt.Errorf("the archive holds %q twice", f.Path)
		}
		isFile[key] = true
		if key == PlaybookName {
			return nil, fmt.Errorf("%s is the name mustra gives the policy's own playbook; rename that file", PlaybookName)
		}
	}
	for _, f := range files {
		for d := path.Dir(strings.ToLower(f.Path)); d != "."; d = path.Dir(d) {
			if isFile[d] {
				return nil, fmt.Errorf("the archive holds %q both as a file and as a folder", d)
			}
		}
	}
	return files, nil
}

// Pack is the canonical archive: sorted, without times or owners, so that
// the same files always give the same bytes and checksum.
func Pack(files []File) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, f := range files {
		mode := int64(0o644)
		if f.Exec {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: f.Path, Mode: mode, Size: int64(len(f.Data)), Format: tar.FormatPAX}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.Data); err != nil {
			return nil, err
		}
	}
	if err := errors.Join(tw.Close(), zw.Close()); err != nil {
		return nil, err
	}
	if buf.Len() > MaxArchive {
		return nil, fmt.Errorf("the files are larger than %d MiB packed", MaxArchive>>20)
	}
	return buf.Bytes(), nil
}

// Unpack writes an archive's files under dir, which must exist and be
// private to the caller. Nothing is written unless every path is good.
func Unpack(archive []byte, dir string) error {
	files, err := Read(archive)
	if err != nil {
		return err
	}
	for _, f := range files {
		rel := filepath.FromSlash(f.Path)
		if !filepath.IsLocal(rel) {
			return fmt.Errorf("%q leaves the folder", f.Path)
		}
		dst := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		mode := os.FileMode(0o600)
		if f.Exec {
			mode = 0o700
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		_, err = out.Write(f.Data)
		if err = errors.Join(err, out.Close()); err != nil {
			return err
		}
	}
	return nil
}

// collector applies the limits while an archive is read.
type collector struct {
	files []File
	total int64
}

func (c *collector) add(name string, exec bool, r io.Reader) error {
	name = strings.TrimPrefix(name, "./")
	if skipped(name) {
		return nil
	}
	if err := checkPath(name); err != nil {
		return err
	}
	if len(c.files) == MaxFiles {
		return fmt.Errorf("the archive holds more than %d files", MaxFiles)
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxUnpacked-c.total+1))
	if err != nil {
		return fmt.Errorf("the archive is damaged at %q: %w", name, err)
	}
	if c.total += int64(len(data)); c.total > MaxUnpacked {
		return fmt.Errorf("the files are larger than %d MiB unpacked", MaxUnpacked>>20)
	}
	c.files = append(c.files, File{Path: name, Exec: exec, Data: data})
	return nil
}

// skipped is what archives of a working folder carry and Ansible never reads.
func skipped(name string) bool {
	parts := strings.Split(name, "/")
	return slices.Contains(parts, ".git") || slices.Contains(parts, "__MACOSX") || parts[len(parts)-1] == ".DS_Store"
}

func checkPath(name string) error {
	switch {
	case name == "" || len(name) > maxPath || strings.Count(name, "/") >= maxDepth:
		return fmt.Errorf("%.80q is not a usable file name: too long or too deep", name)
	case !utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) || strings.ContainsAny(name, `\:`):
		return fmt.Errorf("%.80q is not a usable file name", name)
	case path.IsAbs(name) || path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../"):
		return fmt.Errorf("%.80q does not stay inside the archive's folder", name)
	}
	return nil
}

func readZip(archive []byte) ([]File, error) {
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("the archive is damaged: %w", err)
	}
	var c collector
	for _, f := range zr.File {
		mode := f.Mode()
		if mode.IsDir() {
			continue
		}
		if !mode.IsRegular() && !skipped(f.Name) {
			return nil, fmt.Errorf("%.80q is a link or a special file; only plain files can be sent", f.Name)
		}
		r, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("the archive is damaged at %.80q: %w", f.Name, err)
		}
		err = c.add(f.Name, mode&0o111 != 0, r)
		r.Close()
		if err != nil {
			return nil, err
		}
	}
	return c.files, nil
}

func readTar(r io.Reader) ([]File, error) {
	// Headers count too: an archive can be made of nothing else.
	tr := tar.NewReader(io.LimitReader(r, MaxUnpacked+MaxFiles*4096))
	var c collector
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return c.files, nil
		}
		if err != nil {
			return nil, fmt.Errorf("the archive is damaged or too large: %w", err)
		}
		switch h.Typeflag {
		case tar.TypeDir, tar.TypeXGlobalHeader:
			continue
		case tar.TypeReg:
		default:
			if skipped(h.Name) {
				continue
			}
			return nil, fmt.Errorf("%.80q is a link or a special file; only plain files can be sent", h.Name)
		}
		if err := c.add(h.Name, h.Mode&0o111 != 0, tr); err != nil {
			return nil, err
		}
	}
}

// unwrap takes off a single outer folder that holds what Ansible looks for.
func unwrap(files []File) []File {
	top, _, _ := strings.Cut(files[0].Path, "/")
	if slices.Contains(known, top) {
		return files
	}
	found := false
	for _, f := range files {
		rest, ok := strings.CutPrefix(f.Path, top+"/")
		if !ok {
			return files
		}
		if inner, _, nested := strings.Cut(rest, "/"); nested && slices.Contains(known, inner) {
			found = true
		}
	}
	if !found {
		return files
	}
	for i := range files {
		files[i].Path = strings.TrimPrefix(files[i].Path, top+"/")
	}
	return files
}
