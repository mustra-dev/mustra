// Package pkgdb reads the databases Linux package managers leave on disk:
// dpkg's, apk's and rpm's, from bytes already in memory. It is for software
// inside container images, whose tools cannot be run and whose files may have
// been made to mislead or exhaust a reader. So every length, offset and page
// number is checked, work is bounded by the size of the input, and a database
// that does not add up is an error rather than a shorter list.
package pkgdb

import (
	"bytes"
	"errors"
	"path"
	"strings"
)

// Package is one installed distribution package. Source and SourceVersion are
// what advisories are filed under; they are the package's own name and version
// when it was built from a source of the same name.
type Package struct {
	Name, Version, Source, SourceVersion string
	// Module and Vendor are an rpm package's: the module stream it is from
	// ("nodejs:20") and who built it.
	Module, Vendor string
}

// DistributionVendor reports whether an rpm package's vendor is one of the
// distributions whose advisories packages are matched against. Theirs say
// nothing about another vendor's package of the same name.
func DistributionVendor(vendor string) bool {
	v := strings.ToLower(vendor)
	if strings.HasPrefix(v, "obs://") { // anybody's project on openSUSE's build service
		return false
	}
	// By part of the name: "Rocky" became "Rocky Enterprise Software
	// Foundation", and AlmaLinux 8 still has packages by "CloudLinux".
	for _, name := range []string{"red hat", "rocky", "almalinux", "cloudlinux", "suse", "amazon"} {
		if strings.Contains(v, name) {
			return true
		}
	}
	return false
}

// ModuleStream cuts a modularity label, name:stream:version:context, to its
// first two parts.
func ModuleStream(label string) string {
	parts := strings.SplitN(label, ":", 3)
	if len(parts) < 3 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return parts[0] + ":" + parts[1]
}

var (
	// ErrTooMany says the list was cut off at the caller's limit.
	ErrTooMany = errors.New("more packages than are listed")
	errDamaged = errors.New("the package database is damaged")
)

// collector gathers packages up to a limit and hands over the files they own.
type collector struct {
	max   int
	owned func(string)
	out   []Package
}

func (c *collector) add(p Package) error {
	if p.Name == "" || p.Version == "" {
		return nil
	}
	if len(c.out) >= c.max {
		return ErrTooMany
	}
	c.out = append(c.out, p)
	return nil
}

func (c *collector) own(p string) {
	if c.owned != nil {
		c.owned(path.Clean("/" + p))
	}
}

// Dpkg reads dpkg's status file, or one of the files distroless images have
// in status.d instead.
func Dpkg(data []byte, max int) ([]Package, error) {
	c := &collector{max: max}
	var p Package
	installed := true
	flush := func() error {
		cur, ok := p, installed
		p, installed = Package{}, true
		if !ok {
			return nil
		}
		if cur.Source == "" {
			cur.Source = cur.Name
		}
		if cur.SourceVersion == "" {
			cur.SourceVersion = cur.Version
		}
		return c.add(cur)
	}
	for line := range bytes.Lines(data) {
		line = bytes.TrimRight(line, "\r\n")
		if len(line) == 0 {
			if err := flush(); err != nil {
				return c.out, err
			}
			continue
		}
		key, value, ok := bytes.Cut(line, []byte(":"))
		if !ok || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		switch string(key) {
		case "Package":
			p.Name = field(value)
		case "Version":
			p.Version = field(value)
		case "Source": // "openssl" or, when its version differs, "gcc-12 (12.2.0-14)"
			name, version, _ := strings.Cut(field(value), " ")
			p.Source, p.SourceVersion = name, strings.Trim(version, " ()")
		case "Status": // "install ok installed"; a removed package keeps its entry
			installed = strings.HasSuffix(field(value), " installed")
		}
	}
	return c.out, flush()
}

func field(v []byte) string { return string(bytes.TrimSpace(v)) }

// DpkgFiles reads a package's file list: a .list file, one path per line, or
// an .md5sums file, whose lines start with a checksum.
func DpkgFiles(data []byte, md5sums bool, owned func(string)) {
	c := &collector{owned: owned}
	for line := range bytes.Lines(data) {
		p := string(bytes.TrimRight(line, "\r\n"))
		if md5sums {
			_, p, _ = strings.Cut(p, "  ")
		}
		if p != "" {
			c.own(p)
		}
	}
}

// Apk reads apk's installed database, handing each file a package owns to
// owned.
func Apk(data []byte, max int, owned func(string)) ([]Package, error) {
	c := &collector{max: max, owned: owned}
	var p Package
	dir := ""
	flush := func() error {
		cur := p
		p, dir = Package{}, ""
		if cur.Source == "" {
			cur.Source = cur.Name
		}
		cur.SourceVersion = cur.Version
		return c.add(cur)
	}
	for line := range bytes.Lines(data) {
		line = bytes.TrimRight(line, "\r\n")
		if len(line) == 0 {
			if err := flush(); err != nil {
				return c.out, err
			}
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		v := string(line[2:])
		switch line[0] {
		case 'P':
			p.Name = v
		case 'V':
			p.Version = v
		case 'o':
			p.Source = v
		case 'F':
			dir = v
		case 'R':
			c.own(dir + "/" + v)
		}
	}
	return c.out, flush()
}
