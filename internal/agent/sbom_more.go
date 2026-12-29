package agent

import (
	"bytes"
	"compress/zlib"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// --- PHP ------------------------------------------------------------------

// composerInstalled reads vendor/composer/installed.json, Composer's record
// of what it installed: an object with "packages" from Composer 2, the bare
// list from Composer 1.
func (s *sbomScanner) composerInstalled(p string) error {
	data, err := s.readManifest(p)
	if err != nil {
		return err
	}
	type pkg struct {
		Name    string          `json:"name"`
		Version string          `json:"version"`
		License json.RawMessage `json:"license"`
	}
	var doc struct {
		Packages []pkg `json:"packages"`
	}
	if json.Unmarshal(data, &doc) != nil && json.Unmarshal(data, &doc.Packages) != nil {
		return nil
	}
	owner := filepath.Dir(filepath.Dir(filepath.Dir(p)))
	for _, c := range doc.Packages {
		// Composer names are vendor/package and compare without case.
		vendor, name, ok := strings.Cut(strings.ToLower(c.Name), "/")
		if !ok {
			continue
		}
		var licenses []string
		if json.Unmarshal(c.License, &licenses) != nil {
			licenses = []string{npmLicense(c.License)}
		}
		if err := s.add(proto.SBOMComponent{Ecosystem: proto.SBOMEcosystemPackagist, Name: vendor + "/" + name, Version: c.Version,
			PURL: "pkg:composer/" + url.PathEscape(vendor) + "/" + url.PathEscape(name) + "@" + url.PathEscape(c.Version),
			Path: p, Owner: owner, License: strings.Join(licenses, " OR ")}); err != nil {
			return err
		}
	}
	return nil
}

// --- Conda ----------------------------------------------------------------

// condaRecordFile is name-version-build.json; neither the version nor the
// build string contains a dash.
var condaRecordFile = regexp.MustCompile(`^(.+)-([^-]+)-[^-]+\.json$`)

// condaPackage reads one package's record in an environment's conda-meta
// folder. The record also lists every file of the package, so a large one
// can pass the size limit; its file name still says what it is.
//
// The package URL leaves out the channel and build: a component's identity is
// its name and version, and a private channel's address can hold a token.
func (s *sbomScanner) condaPackage(p string) error {
	var rec struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		License string `json:"license"`
	}
	fi, err := os.Stat(p)
	if err != nil {
		return err
	}
	if fi.Size() > s.lim.MaxManifest {
		if m := condaRecordFile.FindStringSubmatch(filepath.Base(p)); m != nil {
			rec.Name, rec.Version = m[1], m[2]
		}
	} else {
		data, err := s.readManifest(p)
		if err != nil {
			return err
		}
		if json.Unmarshal(data, &rec) != nil {
			return nil
		}
	}
	return s.add(proto.SBOMComponent{Ecosystem: proto.SBOMEcosystemConda, Name: rec.Name, Version: rec.Version,
		PURL: "pkg:conda/" + url.PathEscape(rec.Name) + "@" + url.PathEscape(rec.Version), Path: p,
		Owner: filepath.Dir(filepath.Dir(p)), License: rec.License})
}

// --- Rust -----------------------------------------------------------------

// rustSection is where cargo auditable stores a program's dependency list:
// zlib-compressed JSON (github.com/rust-secure-code/cargo-auditable,
// PARSING.md). In Mach-O it is in the __DATA segment.
const rustSection = ".dep-v0"

// rustBinary reports the crates cargo auditable recorded in a program. Only
// those from crates.io: a program's own crate, and one from git or a private
// registry, can share a name with an unrelated crate there and would be
// matched against its advisories. Build dependencies ran at build time and
// are not in the program.
func (s *sbomScanner) rustBinary(f *os.File, magic []byte) error {
	raw := s.rustAuditData(f, magic)
	if raw == nil {
		return nil
	}
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(zr, s.lim.MaxManifest+1))
	if err != nil {
		return nil
	}
	if int64(len(data)) > s.lim.MaxManifest {
		return fmt.Errorf("%s: its Rust dependency list is larger than %d bytes, skipped", f.Name(), s.lim.MaxManifest)
	}
	var info struct {
		Packages []struct {
			Name    string          `json:"name"`
			Version string          `json:"version"`
			Source  json.RawMessage `json:"source"` // a string, or an object for sources added later
			Kind    string          `json:"kind"`
		} `json:"packages"`
	}
	if json.Unmarshal(data, &info) != nil {
		return nil
	}
	for _, c := range info.Packages {
		if c.Kind == "build" || string(c.Source) != `"crates.io"` {
			continue
		}
		if err := s.add(proto.SBOMComponent{Ecosystem: proto.SBOMEcosystemCratesIO, Name: c.Name, Version: c.Version,
			PURL: "pkg:cargo/" + url.PathEscape(c.Name) + "@" + url.PathEscape(c.Version), Path: f.Name(),
			Owner: filepath.Base(f.Name())}); err != nil {
			return err
		}
	}
	return nil
}

// rustAuditData is the section's raw content, or nil. A section larger than
// what it may expand to is not read at all.
func (s *sbomScanner) rustAuditData(f *os.File, magic []byte) []byte {
	limit := uint64(s.lim.MaxManifest)
	switch {
	case bytes.HasPrefix(magic, []byte("\x7fELF")):
		if x, err := elf.NewFile(f); err == nil {
			if sec := x.Section(rustSection); sec != nil && sec.Type != elf.SHT_NOBITS && sec.Size <= limit && sec.FileSize <= limit {
				data, _ := sec.Data()
				return data
			}
		}
	case bytes.HasPrefix(magic, []byte("MZ")):
		if x, err := pe.NewFile(f); err == nil {
			if sec := x.Section(rustSection); sec != nil && uint64(sec.Size) <= limit {
				data, _ := sec.Data()
				return data
			}
		}
	default:
		var x *macho.File
		if bytes.Equal(magic, machoFatMagic) {
			fat, err := macho.NewFatFile(f)
			if err != nil || len(fat.Arches) == 0 {
				return nil
			}
			x = fat.Arches[0].File // every architecture is the same build
		} else {
			var err error
			if x, err = macho.NewFile(f); err != nil {
				return nil
			}
		}
		for _, sec := range x.Sections {
			if sec.Name == rustSection && sec.Seg == "__DATA" && sec.Size <= limit {
				data, _ := sec.Data()
				return data
			}
		}
	}
	return nil
}
