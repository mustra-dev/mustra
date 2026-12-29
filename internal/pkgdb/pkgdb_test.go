package pkgdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const dpkgStatus = `Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.17-1~deb12u2
Description: libraries
 Version: not a field

Package: libgcc-s1
Status: install ok installed
Source: gcc-12 (12.2.0-14+deb12u1)
Version: 12.2.0-14+deb12u1

Package: removed
Status: deinstall ok config-files
Version: 1.0

Package: base-files
Status: hold ok installed
Version: 12.4+deb12u11
`

func TestDpkg(t *testing.T) {
	got, err := Dpkg([]byte(dpkgStatus), 100)
	want := []Package{
		{Name: "libssl3", Version: "3.0.17-1~deb12u2", Source: "openssl", SourceVersion: "3.0.17-1~deb12u2"},
		{Name: "libgcc-s1", Version: "12.2.0-14+deb12u1", Source: "gcc-12", SourceVersion: "12.2.0-14+deb12u1"},
		{Name: "base-files", Version: "12.4+deb12u11", Source: "base-files", SourceVersion: "12.4+deb12u11"},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("%v\n%v", err, got)
	}
	// A distroless status.d file has no Status and may lack the last newline.
	if got, err := Dpkg([]byte("Package: tzdata\nVersion: 2026a-0+deb12u1"), 5); err != nil || len(got) != 1 {
		t.Errorf("status.d: %v %v", got, err)
	}
	if got, err := Dpkg([]byte(dpkgStatus), 1); !errors.Is(err, ErrTooMany) || len(got) != 1 {
		t.Errorf("over the limit: %v %v", got, err)
	}
	var files []string
	own := func(p string) { files = append(files, p) }
	DpkgFiles([]byte("/.\n/usr\n/usr/bin/x\n"), false, own)
	DpkgFiles([]byte("d41d8cd98f00b204e9800998ecf8427e  usr/share/../../../etc/y\n"), true, own)
	if want := "/ /usr /usr/bin/x /etc/y"; strings.Join(files, " ") != want {
		t.Errorf("files %v", files)
	}
}

func TestApk(t *testing.T) {
	var files []string
	got, err := Apk([]byte("P:musl\nV:1.2.5-r1\nF:lib\nR:ld-musl-x86_64.so.1\n\nP:libcrypto3\nV:3.3.7-r0\no:openssl\nF:usr/lib\nR:libcrypto.so.3\nx\n"), 10,
		func(p string) { files = append(files, p) })
	want := []Package{{Name: "musl", Version: "1.2.5-r1", Source: "musl", SourceVersion: "1.2.5-r1"}, {Name: "libcrypto3", Version: "3.3.7-r0", Source: "openssl", SourceVersion: "3.3.7-r0"}}
	if err != nil || !slices.Equal(got, want) || strings.Join(files, " ") != "/lib/ld-musl-x86_64.so.1 /usr/lib/libcrypto.so.3" {
		t.Errorf("%v %v %v", got, files, err)
	}
}

// --- building rpm databases -------------------------------------------------

type tag struct {
	id, typ, count uint32
	data           []byte
}

func rpmHeaderBytes(tags ...tag) []byte {
	var index, data []byte
	be := binary.BigEndian
	for _, g := range tags {
		for g.typ == rpmTypeInt32 && len(data)%4 != 0 {
			data = append(data, 0)
		}
		index = be.AppendUint32(be.AppendUint32(index, g.id), g.typ)
		index = be.AppendUint32(be.AppendUint32(index, uint32(len(data))), g.count)
		data = append(data, g.data...)
	}
	out := be.AppendUint32(be.AppendUint32(nil, uint32(len(tags))), uint32(len(data)))
	return append(append(out, index...), data...)
}

func rpmPackage(name string, epoch uint32, files int) []byte {
	str := func(id uint32, v string) tag { return tag{id, rpmTypeString, 1, append([]byte(v), 0)} }
	tags := []tag{str(rpmTagName, name), str(rpmTagVersion, "1.2"), str(rpmTagRelease, "3.el9"), str(rpmTagSourceRPM, name+"-src-1.2-3.el9.src.rpm")}
	if epoch > 0 {
		tags = append(tags, tag{rpmTagEpoch, rpmTypeInt32, 1, binary.BigEndian.AppendUint32(nil, epoch)})
	}
	var base, dirs []byte
	for i := range files {
		base = append(base, fmt.Sprintf("file-%d\x00", i)...)
		dirs = binary.BigEndian.AppendUint32(dirs, 0)
	}
	return rpmHeaderBytes(append(tags, tag{rpmTagDirIndexes, rpmTypeInt32, uint32(files), dirs}, tag{rpmTagBasenames, rpmTypeStringArray, uint32(files), base},
		tag{rpmTagDirNames, rpmTypeStringArray, 1, []byte("/opt/" + name + "/\x00")})...)
}

func varint(v uint64) []byte {
	out := []byte{byte(v & 0x7f)}
	for v >>= 7; v > 0; v >>= 7 {
		out = append([]byte{byte(v&0x7f) | 0x80}, out...)
	}
	return out
}

// sqliteDB is a two-level database: the schema, an interior page and a leaf
// per blob, with overflow pages where a blob needs them.
func sqliteDB(blobs ...[]byte) []byte {
	const size = 1024
	be := binary.BigEndian
	pages := [][]byte{make([]byte, size), make([]byte, size)}
	leaf := func(page []byte, head int, record []byte, rowid uint64) {
		cell := append(varint(uint64(len(record))), varint(rowid)...)
		local := len(record)
		if local > size-35 {
			least := (size-12)*32/255 - 23
			if local = least + (len(record)-least)%(size-4); local > size-35 {
				local = least
			}
		}
		cell = append(cell, record[:local]...)
		if rest := record[local:]; len(rest) > 0 {
			cell = be.AppendUint32(cell, uint32(len(pages)+1))
			for len(rest) > 0 {
				over, n := make([]byte, size), min(size-4, len(rest))
				copy(over[4:], rest[:n])
				if rest = rest[n:]; len(rest) > 0 {
					be.PutUint32(over, uint32(len(pages)+2))
				}
				pages = append(pages, over)
			}
		}
		at := size - len(cell)
		copy(page[at:], cell)
		page[head] = 0x0d
		be.PutUint16(page[head+3:], 1)
		be.PutUint16(page[head+8:], uint16(at))
	}
	copy(pages[0], sqliteMagic)
	be.PutUint16(pages[0][16:], size)
	text := func(s string) uint64 { return uint64(len(s)*2 + 13) }
	schema := []byte{0}
	for _, c := range []string{"table", "Packages", "Packages"} {
		schema = append(schema, varint(text(c))...)
	}
	schema = append(schema, 1) // a one-byte integer
	schema[0] = byte(len(schema))
	leaf(pages[0], 100, append(schema, "tablePackagesPackages\x02"...), 1)

	root := pages[1]
	root[0] = 0x05
	for i, b := range blobs {
		head := append([]byte{0, 0}, varint(uint64(len(b)*2+12))...)
		head[0] = byte(len(head))
		page := make([]byte, size)
		pages = append(pages, page)
		n := uint32(len(pages))
		leaf(page, 0, append(head, b...), uint64(i+1))
		if i == len(blobs)-1 {
			be.PutUint32(root[8:], n)
			continue
		}
		at := size - (i+1)*8
		be.PutUint32(root[at:], n)
		root[at+4] = byte(i + 1)
		be.PutUint16(root[3:], uint16(i+1))
		be.PutUint16(root[12+i*2:], uint16(at))
	}
	return bytes.Join(pages, nil)
}

func bdbDB(order binary.ByteOrder, blobs ...[]byte) []byte {
	const size = 512
	meta, hash := make([]byte, size), make([]byte, size)
	order.PutUint32(meta[12:], bdbHashMagic)
	order.PutUint32(meta[20:], size)
	pages := [][]byte{meta, hash}
	hash[25] = bdbPageHash
	end, entries := size, 0
	item := func(b []byte) {
		end -= len(b)
		copy(hash[end:], b)
		order.PutUint16(hash[bdbPageHeader+entries*2:], uint16(end))
		entries++
		order.PutUint16(hash[20:], uint16(entries))
	}
	item([]byte{bdbItemInline, 0, 0, 0, 0})
	item([]byte{bdbItemInline, 9, 0, 0, 0}) // the counter
	for i, b := range blobs {
		item([]byte{bdbItemInline, byte(i + 1), 0, 0, 0})
		off := make([]byte, 12)
		off[0] = bdbItemOverflow
		order.PutUint32(off[4:], uint32(len(pages)))
		order.PutUint32(off[8:], uint32(len(b)))
		item(off)
		for len(b) > 0 {
			over, n := make([]byte, size), min(size-bdbPageHeader, len(b))
			over[25] = bdbPageOverflow
			order.PutUint16(over[22:], uint16(n))
			copy(over[bdbPageHeader:], b[:n])
			if b = b[n:]; len(b) > 0 {
				order.PutUint32(over[16:], uint32(len(pages)+1))
			}
			pages = append(pages, over)
		}
	}
	return bytes.Join(pages, nil)
}

func ndbDB(blobs ...[]byte) []byte {
	le := binary.LittleEndian
	out := make([]byte, 4096)
	copy(out, "RpmP")
	le.PutUint32(out[12:], 1)
	for at := 32; at < 4096; at += 16 {
		copy(out[at:], "Slot")
	}
	for i, b := range blobs {
		slot := out[32+i*16:]
		le.PutUint32(slot[4:], uint32(i+1))
		le.PutUint32(slot[8:], uint32(len(out)/16))
		head := make([]byte, 16)
		copy(head, "BlbS")
		le.PutUint32(head[4:], uint32(i+1))
		le.PutUint32(head[12:], uint32(len(b)))
		out = append(append(out, head...), b...)
		for len(out)%16 != 0 {
			out = append(out, 0)
		}
	}
	return out
}

func rpmDBs() map[string][]byte {
	blobs := [][]byte{rpmPackage("small", 0, 1), rpmPackage("large", 2, 300), rpmPackage("last", 0, 0)}
	return map[string][]byte{"sqlite": sqliteDB(blobs...), "bdb": bdbDB(binary.LittleEndian, blobs...), "bdb big-endian": bdbDB(binary.BigEndian, blobs...),
		"ndb": ndbDB(blobs...)}
}

func TestRpm(t *testing.T) {
	want := []Package{{Name: "small", Version: "1.2-3.el9", Source: "small-src", SourceVersion: "1.2-3.el9"}, {Name: "large", Version: "2:1.2-3.el9", Source: "large-src", SourceVersion: "2:1.2-3.el9"},
		{Name: "last", Version: "1.2-3.el9", Source: "last-src", SourceVersion: "1.2-3.el9"}}
	for name, db := range rpmDBs() {
		files := map[string]bool{}
		got, err := Rpm(db, 10, func(p string) { files[p] = true })
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v %v", name, got, err)
		}
		if len(files) != 301 || !files["/opt/large/file-299"] {
			t.Errorf("%s: %d files", name, len(files))
		}
		if got, err := Rpm(db, 2, nil); !errors.Is(err, ErrTooMany) || len(got) != 2 {
			t.Errorf("%s over the limit: %d %v", name, len(got), err)
		}
		// Cut off, it is an error and never just a shorter list.
		for _, n := range []int{len(db) / 2, len(db) - 1024} {
			if _, err := Rpm(db[:n], 10, nil); err == nil {
				t.Errorf("%s cut to %d bytes reads as complete", name, n)
			}
		}
	}
	if _, err := Rpm([]byte("something else"), 10, nil); err == nil {
		t.Error("an unknown format was accepted")
	}
}

// Pages that point back at themselves must end, and end as an error.
func TestRpmLoops(t *testing.T) {
	be := binary.BigEndian
	db := sqliteDB(rpmPackage("a", 0, 0), rpmPackage("b", 0, 0))
	be.PutUint32(db[1024+8:], 2)
	if _, err := Rpm(db, 10, nil); err == nil {
		t.Error("an interior page that is its own child was accepted")
	}
	db = sqliteDB(rpmPackage("big", 0, 400))
	for at := 3 * 1024; at < len(db); at += 1024 {
		be.PutUint32(db[at:], 4)
	}
	if _, err := Rpm(db, 10, nil); err == nil {
		t.Error("an overflow chain that loops was accepted")
	}
	db = bdbDB(binary.LittleEndian, rpmPackage("big", 0, 400))
	binary.LittleEndian.PutUint16(db[2*512+22:], 0)
	binary.LittleEndian.PutUint32(db[2*512+16:], 2)
	if _, err := Rpm(db, 10, nil); err == nil {
		t.Error("an empty overflow page that is its own successor was accepted")
	}
}

func FuzzRpm(f *testing.F) {
	for _, db := range rpmDBs() {
		f.Add(db)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if got, _ := Rpm(data, 100, func(string) {}); len(got) > 100 {
			t.Error("over the limit")
		}
	})
}

func FuzzText(f *testing.F) {
	f.Add([]byte(dpkgStatus))
	f.Add([]byte("P:musl\nV:1.2.5-r1\nF:lib\nR:x\n\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		own := func(p string) {
			if !strings.HasPrefix(p, "/") || strings.Contains(p, "/../") {
				t.Errorf("a path outside the image: %q", p)
			}
		}
		_, _ = Dpkg(data, 100)
		_, _ = Apk(data, 100, own)
		DpkgFiles(data, false, own)
		DpkgFiles(data, true, own)
	})
}

func TestDistributionVendor(t *testing.T) {
	for vendor, want := range map[string]bool{"Red Hat, Inc.": true, "Rocky Enterprise Software Foundation": true, "AlmaLinux": true, "CloudLinux": true, "Amazon Linux": true,
		"SUSE LLC <https://www.suse.com/>": true, "openSUSE": true, "Docker": false, "Fedora Project": false, "obs://build.opensuse.org/home:someone": false, "NVIDIA": false, "": false} {
		if got := DistributionVendor(vendor); got != want {
			t.Errorf("%q: %v", vendor, got)
		}
	}
}

func TestModuleStream(t *testing.T) {
	for label, want := range map[string]string{"nodejs:18:8090020240509091909:9edba152": "nodejs:18", "": "", "nodejs": "", "::": ""} {
		if got := ModuleStream(label); got != want {
			t.Errorf("%q: %q, want %q", label, got, want)
		}
	}
}
