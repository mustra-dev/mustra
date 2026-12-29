package pkgdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strconv"
	"strings"
)

// Rpm reads an rpm database in any of the three formats in use: SQLite
// (Fedora, RHEL 9 and later), Berkeley DB (RHEL 8 and earlier, Amazon Linux 2)
// and rpm's own ndb (SUSE). All three hold one rpm header per package.
func Rpm(data []byte, max int, owned func(string)) ([]Package, error) {
	c := &collector{max: max, owned: owned}
	var err error
	switch {
	case bytes.HasPrefix(data, []byte(sqliteMagic)):
		err = sqlitePackages(data, c.rpmHeader)
	case bytes.HasPrefix(data, []byte("RpmP")):
		err = ndbPackages(data, c.rpmHeader)
	case len(data) >= 16 && (binary.LittleEndian.Uint32(data[12:]) == bdbHashMagic || binary.BigEndian.Uint32(data[12:]) == bdbHashMagic):
		err = bdbPackages(data, c.rpmHeader)
	default:
		err = errors.New("the rpm database has a format that is not known")
	}
	return c.out, err
}

const (
	rpmTagName       = 1000
	rpmTagVersion    = 1001
	rpmTagRelease    = 1002
	rpmTagEpoch      = 1003
	rpmTagVendor     = 1011
	rpmTagSourceRPM  = 1044
	rpmTagDirIndexes = 1116
	rpmTagBasenames  = 1117
	rpmTagDirNames   = 1118
	rpmTagModularity = 5096

	rpmTypeInt32       = 4
	rpmTypeString      = 6
	rpmTypeStringArray = 8

	// rpmMaxFiles bounds one package's file list, far above any real one.
	rpmMaxFiles = 1_000_000
)

// rpmHeader reads one package's header: an index of tags, then the data the
// index points into.
func (c *collector) rpmHeader(h []byte) error {
	if len(h) < 8 {
		return errDamaged
	}
	count, size := uint64(binary.BigEndian.Uint32(h)), uint64(binary.BigEndian.Uint32(h[4:]))
	if 8+count*16+size > uint64(len(h)) {
		return errDamaged
	}
	index, data := h[8:8+count*16], h[8+count*16:8+count*16+size]
	var name, version, release, epoch, source, vendor, module string
	var dirIndexes []byte
	var baseNames, dirNames []string
	seen := map[uint32]bool{}
	for ; len(index) > 0; index = index[16:] {
		tag, typ := binary.BigEndian.Uint32(index), binary.BigEndian.Uint32(index[4:])
		off, n := uint64(binary.BigEndian.Uint32(index[8:])), uint64(binary.BigEndian.Uint32(index[12:]))
		if tag != rpmTagName && tag != rpmTagVersion && tag != rpmTagRelease && tag != rpmTagEpoch && tag != rpmTagSourceRPM &&
			tag != rpmTagDirIndexes && tag != rpmTagBasenames && tag != rpmTagDirNames && tag != rpmTagVendor && tag != rpmTagModularity {
			continue
		}
		if off > size || seen[tag] {
			return errDamaged
		}
		seen[tag] = true
		value := data[off:]
		switch {
		case typ == rpmTypeString:
			s, _, ok := bytes.Cut(value, []byte{0})
			if !ok {
				return errDamaged
			}
			switch tag {
			case rpmTagName:
				name = string(s)
			case rpmTagVersion:
				version = string(s)
			case rpmTagRelease:
				release = string(s)
			case rpmTagSourceRPM:
				source = string(s)
			case rpmTagVendor:
				vendor = string(s)
			case rpmTagModularity:
				module = ModuleStream(string(s))
			}
		case typ == rpmTypeInt32 && (tag == rpmTagEpoch || tag == rpmTagDirIndexes):
			if n*4 > uint64(len(value)) {
				return errDamaged
			}
			if tag == rpmTagDirIndexes {
				dirIndexes = value[:n*4]
			} else if n > 0 {
				epoch = strconv.FormatUint(uint64(binary.BigEndian.Uint32(value)), 10)
			}
		case typ == rpmTypeStringArray && (tag == rpmTagBasenames || tag == rpmTagDirNames):
			if n > uint64(len(value)) || n > rpmMaxFiles { // each string takes a byte at least
				return errDamaged
			}
			list := make([]string, 0, n)
			for range n {
				s, rest, ok := bytes.Cut(value, []byte{0})
				if !ok {
					return errDamaged
				}
				list, value = append(list, string(s)), rest
			}
			if tag == rpmTagBasenames {
				baseNames = list
			} else {
				dirNames = list
			}
		}
	}
	if name == "gpg-pubkey" { // a signing key kept as a package
		return nil
	}
	if name == "" || version == "" {
		return errDamaged
	}
	for i, base := range baseNames {
		if len(dirIndexes) < (i+1)*4 {
			break
		}
		if d := uint64(binary.BigEndian.Uint32(dirIndexes[i*4:])); d < uint64(len(dirNames)) {
			c.own(dirNames[d] + base)
		}
	}
	p := Package{Name: name, Version: version, Module: module, Vendor: vendor}
	if release != "" {
		p.Version += "-" + release
	}
	p.Source, p.SourceVersion = SourceRPM(source)
	if epoch != "" && epoch != "0" {
		p.Version = epoch + ":" + p.Version
		if p.SourceVersion != "" {
			p.SourceVersion = epoch + ":" + p.SourceVersion
		}
	}
	if p.Source == "" || p.SourceVersion == "" {
		p.Source, p.SourceVersion = p.Name, p.Version
	}
	return c.add(p)
}

// SourceRPM splits openssl-3.0.7-27.el9.src.rpm.
func SourceRPM(file string) (name, version string) {
	s, ok := strings.CutSuffix(file, ".src.rpm")
	if !ok {
		return "", ""
	}
	release := strings.LastIndexByte(s, '-')
	if release <= 0 {
		return "", ""
	}
	v := strings.LastIndexByte(s[:release], '-')
	if v <= 0 {
		return "", ""
	}
	return s[:v], s[v+1:]
}

// --- SQLite ---------------------------------------------------------------

const sqliteMagic = "SQLite format 3\x00"

// sqliteFile reads tables of a SQLite database file, enough of the format
// (sqlite.org/fileformat2.html) to list a table's rows. A driver would bring a
// whole database engine to do the same on a file nobody vouches for.
type sqliteFile struct {
	data     []byte
	pageSize int
	usable   int
	seen     []bool // pages used: each belongs to one place in the file
	left     int    // payload bytes that may still be put together
}

func sqlitePackages(data []byte, header func([]byte) error) error {
	if len(data) < 100 {
		return errDamaged
	}
	size := int(binary.BigEndian.Uint16(data[16:]))
	if size == 1 {
		size = 65536
	}
	if size < 512 || size&(size-1) != 0 || len(data) < size {
		return errDamaged
	}
	f := &sqliteFile{data: data, pageSize: size, usable: size - int(data[20]), seen: make([]bool, len(data)/size+1), left: len(data)}
	if f.usable < 480 {
		return errDamaged
	}
	root := uint32(0)
	err := f.table(1, 0, func(row []byte) error {
		cols, err := sqliteRecord(row, 4)
		if err != nil {
			return err
		}
		if len(cols) == 4 && string(cols[0].data) == "table" && string(cols[1].data) == "Packages" {
			root = cols[3].uint32()
		}
		return nil
	})
	if err != nil {
		return err
	}
	if root == 0 {
		return errDamaged
	}
	return f.table(root, 0, func(row []byte) error {
		cols, err := sqliteRecord(row, 2) // hnum, blob
		if err != nil {
			return err
		}
		if len(cols) != 2 {
			return errDamaged
		}
		return header(cols[1].data)
	})
}

func (f *sqliteFile) page(n uint32) ([]byte, error) {
	if n == 0 || uint64(n)*uint64(f.pageSize) > uint64(len(f.data)) {
		return nil, errDamaged
	}
	end := int(n) * f.pageSize
	return f.data[end-f.pageSize : end][:f.usable], nil
}

// table calls row with each row's record, in order.
func (f *sqliteFile) table(n uint32, depth int, row func([]byte) error) error {
	page, err := f.page(n)
	if err != nil || depth > 40 || f.seen[n] {
		return errDamaged
	}
	f.seen[n] = true
	head := 0
	if n == 1 {
		head = 100 // the file header is in the first page
	}
	kind, cells, ptrs := page[head], int(binary.BigEndian.Uint16(page[head+3:])), head+8
	const interior, leaf = 0x05, 0x0d
	if kind == interior {
		ptrs = head + 12
	} else if kind != leaf {
		return errDamaged
	}
	if ptrs+cells*2 > len(page) {
		return errDamaged
	}
	for i := range cells {
		at := int(binary.BigEndian.Uint16(page[ptrs+i*2:]))
		if at+4 > len(page) {
			return errDamaged
		}
		if kind == interior {
			if err := f.table(binary.BigEndian.Uint32(page[at:]), depth+1, row); err != nil {
				return err
			}
			continue
		}
		record, err := f.payload(page, at)
		if err != nil {
			return err
		}
		if err := row(record); err != nil {
			return err
		}
	}
	if kind == interior {
		return f.table(binary.BigEndian.Uint32(page[head+8:]), depth+1, row)
	}
	return nil
}

// payload is a leaf cell's record, put together from its overflow pages.
func (f *sqliteFile) payload(page []byte, at int) ([]byte, error) {
	length, n := sqliteVarint(page[at:])
	if n == 0 {
		return nil, errDamaged
	}
	at += n
	if _, n = sqliteVarint(page[at:]); n == 0 { // the row id
		return nil, errDamaged
	}
	at += n
	// Every byte of a payload is somewhere in the file once.
	if length > uint64(f.left) {
		return nil, errDamaged
	}
	total := int(length)
	f.left -= total
	local, u := total, f.usable
	if total > u-35 {
		least := (u-12)*32/255 - 23
		local = least + (total-least)%(u-4)
		if local > u-35 {
			local = least
		}
	}
	if at+local > len(page) {
		return nil, errDamaged
	}
	if local == total {
		return page[at : at+local], nil
	}
	if at+local+4 > len(page) {
		return nil, errDamaged
	}
	out := append(make([]byte, 0, total), page[at:at+local]...)
	next := binary.BigEndian.Uint32(page[at+local:])
	for len(out) < total {
		over, err := f.page(next)
		if err != nil || f.seen[next] {
			return nil, errDamaged
		}
		f.seen[next] = true
		next = binary.BigEndian.Uint32(over)
		out = append(out, over[4:][:min(len(over)-4, total-len(out))]...)
	}
	return out, nil
}

type sqliteValue struct {
	data    []byte
	integer bool
}

func (v sqliteValue) uint32() uint32 {
	if !v.integer || len(v.data) > 8 {
		return 0
	}
	var n uint64
	for _, b := range v.data {
		n = n<<8 | uint64(b)
	}
	if n > 1<<32-1 {
		return 0
	}
	return uint32(n)
}

// sqliteRecord splits a record into its first max columns.
func sqliteRecord(rec []byte, max int) ([]sqliteValue, error) {
	size, n := sqliteVarint(rec)
	if n == 0 || size < uint64(n) || size > uint64(len(rec)) {
		return nil, errDamaged
	}
	head, body := rec[n:size], rec[size:]
	var out []sqliteValue
	for len(head) > 0 && len(out) < max {
		typ, n := sqliteVarint(head)
		if n == 0 {
			return nil, errDamaged
		}
		head = head[n:]
		var length uint64
		switch {
		case typ >= 12:
			length = (typ - 12) / 2
		case typ <= 4:
			length = typ
		case typ == 5:
			length = 6
		case typ == 6 || typ == 7:
			length = 8
		}
		if length > uint64(len(body)) {
			return nil, errDamaged
		}
		out = append(out, sqliteValue{data: body[:length], integer: typ <= 6})
		body = body[length:]
	}
	return out, nil
}

// sqliteVarint returns a variable-length integer and its size, 0 if it is
// cut off.
func sqliteVarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < 9 && i < len(b); i++ {
		if i == 8 {
			return v<<8 | uint64(b[i]), 9
		}
		v = v<<7 | uint64(b[i]&0x7f)
		if b[i] < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

// --- Berkeley DB ----------------------------------------------------------

const (
	bdbHashMagic     = 0x00061561
	bdbPageHeader    = 26
	bdbPageHash      = 13
	bdbPageHashOld   = 2
	bdbPageOverflow  = 7
	bdbItemInline    = 1
	bdbItemOverflow  = 3
	bdbSmallestValue = 16 // the database's own counter is a 4-byte value
)

// bdbPackages reads every value of a Berkeley DB hash table. The table's
// layout by bucket does not matter for that: its pages are read in file order.
func bdbPackages(data []byte, header func([]byte) error) error {
	if len(data) < 512 {
		return errDamaged
	}
	var order binary.ByteOrder = binary.LittleEndian
	if order.Uint32(data[12:]) != bdbHashMagic {
		order = binary.BigEndian
	}
	size := int64(order.Uint32(data[20:]))
	if size < 512 || size > 65536 || size&(size-1) != 0 {
		return errDamaged
	}
	pageSize := int(size)
	pages := len(data) / pageSize
	page := func(n uint32) []byte {
		if uint64(n) >= uint64(pages) {
			return nil
		}
		return data[int(n)*pageSize : (int(n)+1)*pageSize]
	}
	left, seen := len(data), make([]bool, pages) // as in sqliteFile
	for n := 1; n < pages; n++ {
		p := data[n*pageSize : (n+1)*pageSize]
		if p[25] != bdbPageHash && p[25] != bdbPageHashOld {
			continue
		}
		entries := int(order.Uint16(p[20:]))
		if bdbPageHeader+entries*2 > pageSize {
			return errDamaged
		}
		for i := 1; i < entries; i += 2 { // keys and values alternate
			at, end := int(order.Uint16(p[bdbPageHeader+i*2:])), int(order.Uint16(p[bdbPageHeader+(i-1)*2:]))
			if at >= end || end > pageSize {
				return errDamaged
			}
			item := p[at:end]
			var value []byte
			switch {
			case item[0] == bdbItemInline:
				if value = item[1:]; len(value) < bdbSmallestValue {
					continue
				}
			case item[0] == bdbItemOverflow && len(item) >= 12:
				next, total := order.Uint32(item[4:]), uint64(order.Uint32(item[8:]))
				if total > uint64(left) {
					return errDamaged
				}
				left -= int(total)
				value = make([]byte, 0, total)
				for uint64(len(value)) < total {
					over := page(next)
					if next == 0 || over == nil || over[25] != bdbPageOverflow || seen[next] {
						return errDamaged
					}
					seen[next] = true
					used := min(int(order.Uint16(over[22:])), pageSize-bdbPageHeader, int(total)-len(value))
					if used == 0 {
						return errDamaged
					}
					value = append(value, over[bdbPageHeader:bdbPageHeader+used]...)
					next = order.Uint32(over[16:])
				}
			default:
				return errDamaged
			}
			if err := header(value); err != nil {
				return err
			}
		}
	}
	return nil
}

// --- ndb ------------------------------------------------------------------

// ndbPackages reads rpm's own format: a table of slots, each pointing at one
// package's header.
func ndbPackages(data []byte, header func([]byte) error) error {
	const pageSize, slotSize, blockSize = 4096, 16, 16
	if len(data) < 32 || binary.LittleEndian.Uint32(data[4:]) != 0 { // the format's version
		return errDamaged
	}
	table := uint64(binary.LittleEndian.Uint32(data[12:])) * pageSize
	if table == 0 || table > uint64(len(data)) {
		return errDamaged
	}
	left := len(data)
	for slot := data[32:table]; len(slot) >= slotSize; slot = slot[slotSize:] {
		if !bytes.HasPrefix(slot, []byte("Slot")) {
			return errDamaged
		}
		index := binary.LittleEndian.Uint32(slot[4:])
		if index == 0 { // free
			continue
		}
		at := uint64(binary.LittleEndian.Uint32(slot[8:])) * blockSize
		if at+16 > uint64(len(data)) {
			return errDamaged
		}
		blob := data[at:]
		size := uint64(binary.LittleEndian.Uint32(blob[12:]))
		if !bytes.HasPrefix(blob, []byte("BlbS")) || binary.LittleEndian.Uint32(blob[4:]) != index ||
			size > uint64(len(blob)-16) || size > uint64(left) {
			return errDamaged
		}
		left -= int(size)
		if err := header(blob[16 : 16+size]); err != nil {
			return err
		}
	}
	return nil
}
